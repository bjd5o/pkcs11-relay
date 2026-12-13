//! Public keys, fingerprints, roles and algorithms (wire-format §2).

use std::fmt;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// `sha256:` + 64 lowercase hex characters over the DER SubjectPublicKeyInfo.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn of_spki(spki: &[u8]) -> Self {
        Fingerprint(format!("sha256:{}", hex::encode(Sha256::digest(spki))))
    }

    /// Parse and validate the text form.
    pub fn parse(s: &str) -> Result<Self> {
        let hex_part = s
            .strip_prefix("sha256:")
            .ok_or_else(|| Error::Decode("fingerprint must start with sha256:".into()))?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Decode(
                "fingerprint must be 64 lowercase hex characters".into(),
            ));
        }
        Ok(Fingerprint(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 32 hash bytes.
    pub fn digest(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(&self.0[7..], &mut out).expect("validated at construction");
        out
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.0)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Rsa2048,
    Rsa4096,
    P256,
    P384,
    /// Key agreement only (`encrypt` keys).
    X25519,
    /// `sign` / `auth` hardware keys (EdDSA).
    Ed25519,
    /// A dual key (wire-format §2): ECDSA P-256 plus ML-DSA-87, both signing every message.
    /// Client identity, device, relay-auth and admin-auth keys. Never a hardware-role key.
    P256MlDsa87,
    /// A dual key with ECDSA P-384 as the classical half. Preferred where the platform can make
    /// one; the same roles as [`Algorithm::P256MlDsa87`].
    P384MlDsa87,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Rsa2048 => "rsa-2048",
            Algorithm::Rsa4096 => "rsa-4096",
            Algorithm::P256 => "p256",
            Algorithm::P384 => "p384",
            Algorithm::X25519 => "x25519",
            Algorithm::Ed25519 => "ed25519",
            Algorithm::P256MlDsa87 => "p256+mldsa87",
            Algorithm::P384MlDsa87 => "p384+mldsa87",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "rsa-2048" => Algorithm::Rsa2048,
            "rsa-4096" => Algorithm::Rsa4096,
            "p256" => Algorithm::P256,
            "p384" => Algorithm::P384,
            "x25519" => Algorithm::X25519,
            "ed25519" => Algorithm::Ed25519,
            "p256+mldsa87" => Algorithm::P256MlDsa87,
            "p384+mldsa87" => Algorithm::P384MlDsa87,
            _ => return Err(Error::Decode(format!("unknown algorithm `{s}`"))),
        })
    }

    /// A dual key: a classical ECDSA half plus ML-DSA-87.
    pub fn is_dual(self) -> bool {
        matches!(self, Algorithm::P256MlDsa87 | Algorithm::P384MlDsa87)
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Algorithm::Rsa2048 | Algorithm::Rsa4096)
    }

    /// NIST curves that sign with ECDSA.
    pub fn is_ecdsa(self) -> bool {
        matches!(self, Algorithm::P256 | Algorithm::P384)
    }

    /// Curves that do ECDH (`encrypt` keys).
    pub fn is_ecdh(self) -> bool {
        matches!(self, Algorithm::P256 | Algorithm::P384 | Algorithm::X25519)
    }

    /// Field size in bytes: the ECDH shared-secret length, and half a raw ECDSA signature.
    pub fn ec_field_len(self) -> Option<usize> {
        match self {
            Algorithm::P256 | Algorithm::X25519 => Some(32),
            Algorithm::P384 => Some(48),
            _ => None,
        }
    }

    /// The peer public key length for ECDH: an uncompressed point, or 32 bytes for X25519.
    pub fn ecdh_peer_len(self) -> Option<usize> {
        match self {
            Algorithm::P256 => Some(65),
            Algorithm::P384 => Some(97),
            Algorithm::X25519 => Some(32),
            _ => None,
        }
    }

    /// RSA modulus length in bytes (`k`), if RSA.
    pub fn rsa_modulus_len(self) -> Option<usize> {
        match self {
            Algorithm::Rsa2048 => Some(256),
            Algorithm::Rsa4096 => Some(512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Sign,
    Auth,
    Encrypt,
    Attest,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Sign => "sign",
            Role::Auth => "auth",
            Role::Encrypt => "encrypt",
            Role::Attest => "attest",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "sign" => Role::Sign,
            "auth" => Role::Auth,
            "encrypt" => Role::Encrypt,
            "attest" => Role::Attest,
            _ => return Err(Error::Decode(format!("unknown role `{s}`"))),
        })
    }

    /// Whether a hardware key of `alg` may hold this role (wire-format §2).
    pub fn allows(self, alg: Algorithm) -> bool {
        match self {
            Role::Sign | Role::Auth => alg.is_rsa() || alg.is_ecdsa() || alg == Algorithm::Ed25519,
            Role::Encrypt => alg.is_rsa() || alg.is_ecdh(),
            // Dual attest keys wait for PIV ML-DSA slots (docs/pqc-plan.md, "Cards").
            Role::Attest => alg == Algorithm::P256,
        }
    }
}

#[derive(Clone)]
enum Material {
    Rsa(rsa::PublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    X25519([u8; 32]),
    Ed25519(ed25519_dalek::VerifyingKey),
    Dual(Box<DualMaterial>),
}

#[derive(Clone)]
struct DualMaterial {
    classical: Classical,
    mldsa87: ml_dsa::VerifyingKey<ml_dsa::MlDsa87>,
}

/// A dual key's classical half.
#[derive(Clone)]
enum Classical {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
}

impl Classical {
    fn point(&self) -> Vec<u8> {
        match self {
            Classical::P256(k) => k.to_sec1_point(false).as_bytes().to_vec(),
            Classical::P384(k) => k.to_sec1_point(false).as_bytes().to_vec(),
        }
    }
}

/// Length of a P-256 SubjectPublicKeyInfo (uncompressed point).
pub const P256_SPKI_LEN: usize = 91;
/// Length of a P-384 SubjectPublicKeyInfo (uncompressed point).
pub const P384_SPKI_LEN: usize = 120;
/// Length of an ML-DSA-87 public key (FIPS 204).
pub const MLDSA87_PUBLIC_LEN: usize = 2_592;
/// Length of an ML-DSA-87 SubjectPublicKeyInfo.
pub const MLDSA87_SPKI_LEN: usize = 2_614;
/// A `p256+mldsa87` key's encoding: the P-256 SPKI followed by the ML-DSA-87 SPKI
/// (wire-format §2).
pub const DUAL_P256_KEY_LEN: usize = P256_SPKI_LEN + MLDSA87_SPKI_LEN;
/// A `p384+mldsa87` key's encoding: the P-384 SPKI followed by the ML-DSA-87 SPKI.
pub const DUAL_P384_KEY_LEN: usize = P384_SPKI_LEN + MLDSA87_SPKI_LEN;
/// Length of an ML-DSA-87 signature (FIPS 204).
pub const MLDSA87_SIG_LEN: usize = 4_627;
/// A `p256+mldsa87` signature: P-256 `r || s` followed by the ML-DSA-87 signature
/// (wire-format §1.4).
pub const DUAL_P256_SIG_LEN: usize = 64 + MLDSA87_SIG_LEN;
/// A `p384+mldsa87` signature: P-384 `r || s` (96 bytes) followed by the ML-DSA-87 signature.
pub const DUAL_P384_SIG_LEN: usize = 96 + MLDSA87_SIG_LEN;

/// A protocol signature (wire-format §1.4): 64 bytes for P-256 and Ed25519 keys,
/// [`DUAL_P256_SIG_LEN`] or [`DUAL_P384_SIG_LEN`] for dual keys. Which length a message needs
/// depends on its signer's key, which [`PublicKey::verify_message`] checks.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Accept the lengths a protocol signature can have.
    pub fn from_bytes(b: Vec<u8>) -> Result<Self> {
        match b.len() {
            64 | DUAL_P256_SIG_LEN | DUAL_P384_SIG_LEN => Ok(Signature(b)),
            n => Err(Error::Decode(format!(
                "a signature is 64, {DUAL_P256_SIG_LEN} or {DUAL_P384_SIG_LEN} bytes, not {n}"
            ))),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Refuse a key that is not a dual key (P-256 or P-384, plus ML-DSA-87). Every key the apps
/// and the provider make for themselves (client, device, relay-auth, admin-auth) is dual
/// (docs/pqc-plan.md).
pub fn require_dual(key: &PublicKey, what: &str) -> Result<()> {
    if key.algorithm().is_dual() {
        Ok(())
    } else {
        Err(Error::InvalidKey(format!(
            "{what} keys are dual: P-256 or P-384, plus ML-DSA-87"
        )))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({} bytes)", self.0.len())
    }
}

/// A single P-256 `r || s` or Ed25519 signature.
impl From<[u8; 64]> for Signature {
    fn from(b: [u8; 64]) -> Self {
        Signature(b.to_vec())
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A parsed public key in its single accepted SPKI encoding.
#[derive(Clone)]
pub struct PublicKey {
    spki: Vec<u8>,
    fingerprint: Fingerprint,
    algorithm: Algorithm,
    material: Material,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({}, {})",
            self.algorithm.as_str(),
            self.fingerprint
        )
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.spki == other.spki
    }
}
impl Eq for PublicKey {}

/// DER of the `prime256v1` named-curve OID: `CKA_EC_PARAMS` for P-256 keys.
pub const P256_EC_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// DER of the `secp384r1` OID: `CKA_EC_PARAMS` for P-384 keys.
pub const P384_EC_PARAMS: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// DER of the `id-X25519` OID (RFC 8410): `CKA_EC_PARAMS` for X25519 keys.
pub const X25519_EC_PARAMS: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x6e];
/// DER of the `id-Ed25519` OID (RFC 8410): `CKA_EC_PARAMS` for Ed25519 keys.
pub const ED25519_EC_PARAMS: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";
const OID_X25519: &str = "1.3.101.110";

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_ED25519: &str = "1.3.101.112";
/// `id-ml-dsa-87` (FIPS 204, RFC 9881).
const OID_MLDSA87: &str = "2.16.840.1.101.3.4.3.19";

/// Parse a canonical ML-DSA-87 SubjectPublicKeyInfo (absent parameters). Only ever a dual key's
/// half: a standalone ML-DSA-87 key is not a protocol key.
fn parse_mldsa87_spki(spki: &[u8]) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>> {
    use p256::pkcs8::der::Decode;
    use p256::pkcs8::spki::SubjectPublicKeyInfoRef;
    use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
    let info = SubjectPublicKeyInfoRef::from_der(spki)
        .map_err(|e| Error::InvalidKey(format!("not a SubjectPublicKeyInfo: {e}")))?;
    if info.algorithm.oid.to_string() != OID_MLDSA87 {
        return Err(Error::InvalidKey(
            "the second half of a dual key must be ML-DSA-87".into(),
        ));
    }
    let k = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::from_public_key_der(spki)
        .map_err(|e| Error::InvalidKey(format!("bad ML-DSA-87 key: {e}")))?;
    let der = k
        .to_public_key_der()
        .map_err(|e| Error::InvalidKey(e.to_string()))?;
    if der.as_bytes() != spki {
        return Err(Error::InvalidKey(
            "ML-DSA-87 key is not in its canonical encoding".into(),
        ));
    }
    Ok(k)
}

impl PublicKey {
    /// Parse a key in its wire encoding (wire-format §2): a DER SubjectPublicKeyInfo, or a dual
    /// key's two SPKIs back to back. Only the canonical encoding of each supported algorithm is
    /// accepted: the input must equal what the key re-encodes to.
    pub fn from_spki(spki: &[u8]) -> Result<Self> {
        match spki.len() {
            DUAL_P256_KEY_LEN => Self::from_dual(spki, P256_SPKI_LEN),
            DUAL_P384_KEY_LEN => Self::from_dual(spki, P384_SPKI_LEN),
            _ => Self::from_single_spki(spki),
        }
    }

    /// A dual key from its two halves as platforms export them: the uncompressed classical
    /// point (65 bytes for P-256, 97 for P-384) and the raw ML-DSA-87 public key (2 592 bytes).
    pub fn dual_from_parts(classical_point: &[u8], mldsa87_raw: &[u8]) -> Result<Self> {
        use p256::pkcs8::EncodePublicKey;
        if classical_point.first() != Some(&0x04) {
            return Err(Error::InvalidKey(
                "the classical half must be an uncompressed point".into(),
            ));
        }
        let mut enc = match classical_point.len() {
            65 => p256::ecdsa::VerifyingKey::from_sec1_bytes(classical_point)
                .map_err(|e| Error::InvalidKey(format!("bad P-256 point: {e}")))?
                .to_public_key_der(),
            97 => p384::ecdsa::VerifyingKey::from_sec1_bytes(classical_point)
                .map_err(|e| Error::InvalidKey(format!("bad P-384 point: {e}")))?
                .to_public_key_der(),
            n => {
                return Err(Error::InvalidKey(format!(
                    "the classical half is a 65-byte P-256 or 97-byte P-384 point, not {n} bytes"
                )))
            }
        }
        .map_err(|e| Error::InvalidKey(e.to_string()))?
        .into_vec();
        let raw = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(mldsa87_raw).map_err(
            |_| {
                Error::InvalidKey(format!(
                    "an ML-DSA-87 public key is {MLDSA87_PUBLIC_LEN} bytes"
                ))
            },
        )?;
        let m = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&raw);
        enc.extend_from_slice(
            m.to_public_key_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?
                .as_bytes(),
        );
        Self::from_spki(&enc)
    }

    /// A dual key's halves as platforms use them: the uncompressed classical point (P-256 or
    /// P-384) and the raw ML-DSA-87 public key. `None` for any other key.
    pub fn dual_parts(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let Material::Dual(d) = &self.material else {
            return None;
        };
        Some((d.classical.point(), d.mldsa87.encode().to_vec()))
    }

    /// Split at the classical SPKI's length; that length already chose the curve, and the
    /// parsed half must match it.
    fn from_dual(enc: &[u8], classical_len: usize) -> Result<Self> {
        let (c_spki, m_spki) = enc.split_at(classical_len);
        let c = Self::from_single_spki(c_spki)?;
        let (algorithm, classical) = match (c.material, classical_len) {
            (Material::P256(k), P256_SPKI_LEN) => (Algorithm::P256MlDsa87, Classical::P256(k)),
            (Material::P384(k), P384_SPKI_LEN) => (Algorithm::P384MlDsa87, Classical::P384(k)),
            _ => {
                return Err(Error::InvalidKey(
                    "the first half of a dual key must be P-256 or P-384".into(),
                ))
            }
        };
        let mldsa87 = parse_mldsa87_spki(m_spki)?;
        Ok(PublicKey {
            fingerprint: Fingerprint::of_spki(enc),
            spki: enc.to_vec(),
            algorithm,
            material: Material::Dual(Box::new(DualMaterial { classical, mldsa87 })),
        })
    }

    fn from_single_spki(spki: &[u8]) -> Result<Self> {
        use p256::pkcs8::der::Decode;
        use p256::pkcs8::spki::SubjectPublicKeyInfoRef;

        let info = SubjectPublicKeyInfoRef::from_der(spki)
            .map_err(|e| Error::InvalidKey(format!("not a SubjectPublicKeyInfo: {e}")))?;
        let oid = info.algorithm.oid.to_string();
        let (algorithm, material, reencoded) = match oid.as_str() {
            OID_RSA => {
                use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
                use rsa::traits::PublicKeyParts;
                let k = rsa::PublicKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKey(format!("bad RSA key: {e}")))?;
                let alg = match k.n().bit_width() {
                    2048 => Algorithm::Rsa2048,
                    4096 => Algorithm::Rsa4096,
                    b => {
                        return Err(Error::InvalidKey(format!(
                            "RSA modulus of {b} bits not supported"
                        )))
                    }
                };
                let e = k.e().to_be_bytes();
                let first = e.iter().position(|b| *b != 0).unwrap_or(e.len());
                if e[first..] != [0x01, 0x00, 0x01] {
                    return Err(Error::InvalidKey(
                        "RSA public exponent must be 65537".into(),
                    ));
                }
                let der = k
                    .to_public_key_der()
                    .map_err(|e| Error::InvalidKey(e.to_string()))?
                    .into_vec();
                (alg, Material::Rsa(k), der)
            }
            OID_EC => {
                let curve = info
                    .algorithm
                    .parameters_oid()
                    .map_err(|_| Error::InvalidKey("EC key without a named curve".into()))?
                    .to_string();
                match curve.as_str() {
                    OID_P256 => {
                        use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
                        let k = p256::ecdsa::VerifyingKey::from_public_key_der(spki)
                            .map_err(|e| Error::InvalidKey(format!("bad P-256 key: {e}")))?;
                        let der = k
                            .to_public_key_der()
                            .map_err(|e| Error::InvalidKey(e.to_string()))?
                            .into_vec();
                        (Algorithm::P256, Material::P256(k), der)
                    }
                    OID_P384 => {
                        use p384::pkcs8::{DecodePublicKey, EncodePublicKey};
                        let k = p384::ecdsa::VerifyingKey::from_public_key_der(spki)
                            .map_err(|e| Error::InvalidKey(format!("bad P-384 key: {e}")))?;
                        let der = k
                            .to_public_key_der()
                            .map_err(|e| Error::InvalidKey(e.to_string()))?
                            .into_vec();
                        (Algorithm::P384, Material::P384(k), der)
                    }
                    other => return Err(Error::InvalidKey(format!("unsupported curve {other}"))),
                }
            }
            OID_X25519 => {
                use p256::pkcs8::der::Encode;
                if info.algorithm.parameters.is_some() {
                    return Err(Error::InvalidKey("X25519 keys take no parameters".into()));
                }
                let raw: [u8; 32] = info
                    .subject_public_key
                    .as_bytes()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| Error::InvalidKey("X25519 public keys are 32 bytes".into()))?;
                let der = p256::pkcs8::spki::SubjectPublicKeyInfoOwned {
                    algorithm: p256::pkcs8::spki::AlgorithmIdentifierOwned {
                        oid: OID_X25519.parse().expect("oid"),
                        parameters: None,
                    },
                    subject_public_key: p256::pkcs8::der::asn1::BitString::from_bytes(&raw)
                        .map_err(|e| Error::InvalidKey(e.to_string()))?,
                }
                .to_der()
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
                (Algorithm::X25519, Material::X25519(raw), der)
            }
            OID_ED25519 => {
                use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePublicKey};
                let k = ed25519_dalek::VerifyingKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKey(format!("bad Ed25519 key: {e}")))?;
                let der = k
                    .to_public_key_der()
                    .map_err(|e| Error::InvalidKey(e.to_string()))?
                    .into_vec();
                (Algorithm::Ed25519, Material::Ed25519(k), der)
            }
            other => {
                return Err(Error::InvalidKey(format!(
                    "unsupported key algorithm {other}"
                )))
            }
        };
        if reencoded != spki {
            return Err(Error::InvalidKey(
                "SubjectPublicKeyInfo is not in its canonical encoding".into(),
            ));
        }
        Ok(PublicKey {
            fingerprint: Fingerprint::of_spki(spki),
            spki: spki.to_vec(),
            algorithm,
            material,
        })
    }

    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Verify a protocol signature (wire-format §1.4): Ed25519 strict; ECDSA P-256 with
    /// SHA-256 over `msg` and a raw `r || s` signature; or, for a dual key, both a classical and
    /// a pure ML-DSA-87 signature (empty context) over the same `msg`, and both must verify. The
    /// classical half is ECDSA P-256 with SHA-256 (`r || s`, 64 bytes) or ECDSA P-384 with
    /// SHA-384 (96 bytes), per the key. RSA keys and single P-384 keys never sign protocol
    /// messages.
    pub fn verify_message(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        let bad = || Error::Crypto("signature does not verify".into());
        let p256_verify = |k: &p256::ecdsa::VerifyingKey, sig: &[u8]| {
            use p256::ecdsa::signature::Verifier;
            let sig = p256::ecdsa::Signature::from_slice(sig).map_err(|_| bad())?;
            k.verify(msg, &sig).map_err(|_| bad())
        };
        match &self.material {
            Material::P256(k) => p256_verify(k, sig),
            Material::Dual(d) => {
                let classical_len = match d.classical {
                    Classical::P256(_) => 64,
                    Classical::P384(_) => 96,
                };
                if sig.len() != classical_len + MLDSA87_SIG_LEN {
                    return Err(bad());
                }
                let (c_sig, m_sig) = sig.split_at(classical_len);
                match &d.classical {
                    Classical::P256(k) => p256_verify(k, c_sig)?,
                    Classical::P384(k) => {
                        use p384::ecdsa::signature::Verifier;
                        let c_sig = p384::ecdsa::Signature::from_slice(c_sig).map_err(|_| bad())?;
                        k.verify(msg, &c_sig).map_err(|_| bad())?;
                    }
                }
                let m_sig = ml_dsa::EncodedSignature::<ml_dsa::MlDsa87>::try_from(m_sig)
                    .map_err(|_| bad())?;
                let m_sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&m_sig).ok_or_else(bad)?;
                if d.mldsa87.verify_with_context(msg, &[], &m_sig) {
                    Ok(())
                } else {
                    Err(bad())
                }
            }
            Material::Ed25519(k) => {
                let sig: [u8; 64] = sig.try_into().map_err(|_| bad())?;
                k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
                    .map_err(|_| bad())
            }
            Material::Rsa(_) | Material::P384(_) | Material::X25519(_) => Err(Error::Crypto(
                "only P-256, Ed25519 and dual keys sign protocol messages".into(),
            )),
        }
    }

    /// RSA modulus, big-endian without leading zeros (`CKA_MODULUS`).
    pub fn rsa_modulus(&self) -> Option<Vec<u8>> {
        use rsa::traits::PublicKeyParts;
        self.rsa()
            .map(|k| k.n().to_be_bytes_trimmed_vartime().to_vec())
    }

    /// RSA public exponent, big-endian without leading zeros (`CKA_PUBLIC_EXPONENT`).
    pub fn rsa_public_exponent(&self) -> Option<Vec<u8>> {
        use rsa::traits::PublicKeyParts;
        self.rsa()
            .map(|k| k.e().to_be_bytes_trimmed_vartime().to_vec())
    }

    /// The public point: uncompressed for P-256 (65 bytes) and P-384 (97), the 32-byte
    /// u-coordinate for X25519. `CKA_EC_POINT` is this wrapped in a DER OCTET STRING.
    pub fn ec_point(&self) -> Option<Vec<u8>> {
        match &self.material {
            Material::P256(k) => Some(k.to_sec1_point(false).as_bytes().to_vec()),
            Material::P384(k) => Some(k.to_sec1_point(false).as_bytes().to_vec()),
            Material::X25519(raw) => Some(raw.to_vec()),
            Material::Ed25519(k) => Some(k.as_bytes().to_vec()),
            _ => None,
        }
    }

    /// The key as Security.framework's `SecKeyCreateWithData` and a keychain token item take
    /// it: the uncompressed X9.63 point for P-256 and P-384, the PKCS#1 `RSAPublicKey` DER for
    /// RSA. `None` for the algorithms the keychain doesn't have (X25519, Ed25519, dual keys).
    pub fn sec_key_data(&self) -> Option<Vec<u8>> {
        use rsa::pkcs1::EncodeRsaPublicKey;
        match &self.material {
            Material::P256(_) | Material::P384(_) => self.ec_point(),
            Material::Rsa(k) => k.to_pkcs1_der().ok().map(|d| d.as_bytes().to_vec()),
            _ => None,
        }
    }

    /// `CKA_EC_PARAMS` for EC keys.
    pub fn ec_params(&self) -> Option<&'static [u8]> {
        match self.algorithm {
            Algorithm::P256 => Some(&P256_EC_PARAMS),
            Algorithm::P384 => Some(&P384_EC_PARAMS),
            Algorithm::X25519 => Some(&X25519_EC_PARAMS),
            Algorithm::Ed25519 => Some(&ED25519_EC_PARAMS),
            _ => None,
        }
    }

    pub(crate) fn rsa(&self) -> Option<&rsa::PublicKey> {
        match &self.material {
            Material::Rsa(k) => Some(k),
            _ => None,
        }
    }

    pub(crate) fn ed25519(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        match &self.material {
            Material::Ed25519(k) => Some(k),
            _ => None,
        }
    }

    pub(crate) fn p384(&self) -> Option<&p384::ecdsa::VerifyingKey> {
        match &self.material {
            Material::P384(k) => Some(k),
            _ => None,
        }
    }

    pub(crate) fn p256(&self) -> Option<&p256::ecdsa::VerifyingKey> {
        match &self.material {
            Material::P256(k) => Some(k),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The device key from wire-format §2.
    const DEVICE_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200048b9432b61c9144081b2eff864829ab0440cbe555b62ada198b8131e4e8fcf1f4226fbd788f8a53a858048fc0751d0e773303972e8a645718d4a3055383456528";

    #[test]
    fn wire_format_example_fingerprint() {
        let k = PublicKey::from_spki(&hex::decode(DEVICE_SPKI).unwrap()).unwrap();
        assert_eq!(k.algorithm(), Algorithm::P256);
        assert_eq!(
            k.fingerprint().as_str(),
            "sha256:d2d3e0fc4b057ee2319854654ec5747eb63a3395343c3d9010afaddb0097f786"
        );
    }

    #[test]
    fn rejects_compressed_point() {
        use p256::pkcs8::der::Encode;
        let k = PublicKey::from_spki(&hex::decode(DEVICE_SPKI).unwrap()).unwrap();
        let point = k.p256().unwrap().to_sec1_point(true);
        let alg = p256::pkcs8::spki::AlgorithmIdentifierOwned {
            oid: "1.2.840.10045.2.1".parse().unwrap(),
            parameters: Some(
                p256::pkcs8::der::Any::encode_from(
                    &p256::pkcs8::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
                )
                .unwrap(),
            ),
        };
        let spki = p256::pkcs8::spki::SubjectPublicKeyInfoOwned {
            algorithm: alg,
            subject_public_key: p256::pkcs8::der::asn1::BitString::from_bytes(point.as_bytes())
                .unwrap(),
        }
        .to_der()
        .unwrap();
        assert!(PublicKey::from_spki(&spki).is_err());
    }

    #[test]
    fn fingerprint_parse() {
        assert!(Fingerprint::parse(
            "sha256:D2D3e0fc4b057ee2319854654ec5747eb63a3395343c3d9010afaddb0097f786"
        )
        .is_err());
        assert!(Fingerprint::parse("sha1:d2d3").is_err());
        assert!(Fingerprint::parse(
            "sha256:d2d3e0fc4b057ee2319854654ec5747eb63a3395343c3d9010afaddb0097f786"
        )
        .is_ok());
    }

    #[test]
    fn roles_and_algorithms() {
        assert!(Role::Encrypt.allows(Algorithm::X25519));
        assert!(!Role::Sign.allows(Algorithm::X25519));
        assert!(Role::Sign.allows(Algorithm::P384));
        assert!(!Role::Attest.allows(Algorithm::P384));
        assert!(!Role::Attest.allows(Algorithm::Rsa2048));
        assert!(Role::Sign.allows(Algorithm::Ed25519));
        assert!(!Role::Encrypt.allows(Algorithm::Ed25519));
        assert!(Role::Auth.allows(Algorithm::Rsa4096));
        for role in [Role::Sign, Role::Auth, Role::Encrypt, Role::Attest] {
            assert!(!role.allows(Algorithm::P256MlDsa87), "{role:?}");
            assert!(!role.allows(Algorithm::P384MlDsa87), "{role:?}");
        }
        assert_eq!(
            Algorithm::parse("p256+mldsa87").unwrap(),
            Algorithm::P256MlDsa87
        );
        assert_eq!(
            Algorithm::parse("p384+mldsa87").unwrap(),
            Algorithm::P384MlDsa87
        );
        assert!(Algorithm::P384MlDsa87.is_dual() && !Algorithm::P384.is_dual());
    }

    /// Both dual shapes: (key, algorithm, classical SPKI length, classical signature length).
    fn duals() -> Vec<(crate::signing::SoftwareKey, Algorithm, usize, usize)> {
        use crate::signing::SoftwareKey;
        vec![
            (
                SoftwareKey::generate_dual_p256(),
                Algorithm::P256MlDsa87,
                P256_SPKI_LEN,
                64,
            ),
            (
                SoftwareKey::generate_dual(),
                Algorithm::P384MlDsa87,
                P384_SPKI_LEN,
                96,
            ),
        ]
    }

    #[test]
    fn dual_key_encoding() {
        for (k, alg, c_len, _) in duals() {
            let pk = k.public_key();
            assert_eq!(pk.algorithm(), alg);
            assert_eq!(pk.spki().len(), c_len + MLDSA87_SPKI_LEN);
            assert_eq!(pk.fingerprint(), &Fingerprint::of_spki(pk.spki()));
            // The first half is the classical SPKI, the second the ML-DSA-87 SPKI (absent
            // parameters).
            let (c, m) = pk.spki().split_at(c_len);
            let single = if c_len == P256_SPKI_LEN {
                Algorithm::P256
            } else {
                Algorithm::P384
            };
            assert_eq!(PublicKey::from_spki(c).unwrap().algorithm(), single);
            assert_eq!(
                hex::encode(&m[..22]),
                "30820a3230 0b0609608648016503040313 03820a2100".replace(' ', "")
            );
            assert_eq!(PublicKey::from_spki(pk.spki()).unwrap(), pk);
            let (point, raw) = pk.dual_parts().unwrap();
            assert_eq!(
                (point.len(), raw.len()),
                (
                    if c_len == P256_SPKI_LEN { 65 } else { 97 },
                    MLDSA87_PUBLIC_LEN
                )
            );
            assert_eq!(PublicKey::dual_from_parts(&point, &raw).unwrap(), pk);
            assert!(PublicKey::dual_from_parts(&point[1..], &raw).is_err());
            assert!(PublicKey::dual_from_parts(&point[..point.len() - 1], &raw).is_err());
            assert!(PublicKey::dual_from_parts(&point, &raw[1..]).is_err());
        }
        assert_eq!(DUAL_P256_KEY_LEN, 2_705);
        assert_eq!(DUAL_P384_KEY_LEN, 2_734);
    }

    #[test]
    fn dual_key_rejects_other_shapes() {
        for (k, _, c_len, _) in duals() {
            let pk = k.public_key();
            let (c, m) = pk.spki().split_at(c_len);
            // A standalone ML-DSA-87 key is not a protocol key.
            assert!(PublicKey::from_spki(m).is_err());
            // The halves in the wrong order are not a dual key.
            let swapped = [m, c].concat();
            assert!(PublicKey::from_spki(&swapped).is_err());
            // The classical half replaced by any other algorithm of the same length is refused.
            let ed = crate::signing::SoftwareKey::generate_ed25519().public_key();
            let mut other = ed.spki().to_vec();
            other.resize(c_len, 0);
            assert!(PublicKey::from_spki(&[&other[..], m].concat()).is_err());
            // ML-DSA-65's OID in place of ML-DSA-87's.
            let mut wrong_oid = pk.spki().to_vec();
            wrong_oid[c_len + 16] = 0x12;
            assert!(PublicKey::from_spki(&wrong_oid).is_err());
            // Trailing or missing bytes.
            assert!(PublicKey::from_spki(&[pk.spki(), &[0]].concat()).is_err());
            assert!(PublicKey::from_spki(&pk.spki()[..pk.spki().len() - 1]).is_err());
        }
    }

    #[test]
    fn dual_curves_cannot_be_mixed() {
        // A P-384 SPKI where the P-256 length is expected can't occur (lengths differ), so build
        // a P-256-length dual key whose first half claims P-384 by its OID: refused.
        let k = crate::signing::SoftwareKey::generate_dual_p256().public_key();
        let mut bad = k.spki().to_vec();
        // The curve OID's last byte: prime256v1 ...03 01 07 -> anything else.
        let pos = bad
            .windows(3)
            .position(|w| w == [0x03, 0x01, 0x07])
            .unwrap();
        bad[pos + 2] = 0x08;
        assert!(PublicKey::from_spki(&bad).is_err());
        // A P-384 dual signature never verifies under a P-256 dual key, and vice versa.
        let p256 = crate::signing::SoftwareKey::generate_dual_p256();
        let p384 = crate::signing::SoftwareKey::generate_dual();
        let s256 = p256.sign(b"msg");
        let s384 = p384.sign(b"msg");
        assert!(p256
            .public_key()
            .verify_message(b"msg", s384.as_bytes())
            .is_err());
        assert!(p384
            .public_key()
            .verify_message(b"msg", s256.as_bytes())
            .is_err());
    }

    #[test]
    fn dual_signatures_need_both_halves() {
        for (k, _, _, c_sig) in duals() {
            let pk = k.public_key();
            let sig = k.sign(b"msg").into_bytes();
            assert_eq!(sig.len(), c_sig + MLDSA87_SIG_LEN);
            pk.verify_message(b"msg", &sig).unwrap();
            assert!(pk.verify_message(b"msG", &sig).is_err());
            // Either half broken fails the whole signature.
            for i in [5, c_sig + 5, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[i] ^= 1;
                assert!(pk.verify_message(b"msg", &bad).is_err(), "byte {i}");
            }
            // Halves from another dual key of the same shape, or only the classical half, are
            // refused.
            let other = if c_sig == 64 {
                crate::signing::SoftwareKey::generate_dual_p256()
            } else {
                crate::signing::SoftwareKey::generate_dual()
            };
            let sig2 = other.sign(b"msg").into_bytes();
            let mixed = [&sig[..c_sig], &sig2[c_sig..]].concat();
            assert!(pk.verify_message(b"msg", &mixed).is_err());
            assert!(pk.verify_message(b"msg", &sig[..c_sig]).is_err());
        }
        // The P-256 half of a dual key, taken alone as a P-256 key: the dual signature is
        // refused (wrong length) and only its first 64 bytes verify, as plain P-256 would.
        let k = crate::signing::SoftwareKey::generate_dual_p256();
        let sig = k.sign(b"msg").into_bytes();
        let (point, _) = k.public_key().dual_parts().unwrap();
        let p256 = {
            use p256::pkcs8::EncodePublicKey;
            let v = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
            PublicKey::from_spki(v.to_public_key_der().unwrap().as_bytes()).unwrap()
        };
        assert!(p256.verify_message(b"msg", &sig).is_err());
        p256.verify_message(b"msg", &sig[..64]).unwrap();
    }

    #[test]
    fn signature_lengths() {
        assert!(Signature::from_bytes(vec![0; 64]).is_ok());
        assert!(Signature::from_bytes(vec![0; DUAL_P256_SIG_LEN]).is_ok());
        assert!(Signature::from_bytes(vec![0; DUAL_P384_SIG_LEN]).is_ok());
        for n in [
            0,
            63,
            65,
            96,
            MLDSA87_SIG_LEN,
            DUAL_P256_SIG_LEN + 1,
            DUAL_P384_SIG_LEN + 1,
        ] {
            assert!(Signature::from_bytes(vec![0; n]).is_err(), "{n}");
        }
    }

    #[test]
    fn require_dual_refuses_single_keys() {
        for (k, _, _, _) in duals() {
            require_dual(&k.public_key(), "client").unwrap();
        }
        let p = crate::signing::SoftwareKey::generate_p256().public_key();
        assert!(require_dual(&p, "client").is_err());
    }
}
