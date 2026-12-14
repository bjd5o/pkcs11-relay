//! The keychain algorithms the extension offers, as requests (docs/cryptotokenkit.md,
//! "Algorithms"). Swift maps each `SecKeyAlgorithm` it is asked about to a [`KeychainAlgorithm`]
//! (anything else is unsupported); whether a key supports it is decided by the core's
//! mechanism check, so `supports` and the request can't disagree, and the result is converted
//! to the format that keychain algorithm returns.

use relay_core::error::{Error, Result};
use relay_core::mechanism::{check_key_mechanism, ckm, KeyUse};
use relay_core::{Algorithm, Mechanism, Op};
use zeroize::Zeroizing;

/// The keychain algorithms that map onto the spec's mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeychainAlgorithm {
    /// `ecdsaSignatureMessageX962SHA256`: `CKM_ECDSA_SHA256`, DER signature.
    EcdsaMessageX962Sha256,
    /// `ecdsaSignatureMessageX962SHA384`: `CKM_ECDSA_SHA384`, DER signature.
    EcdsaMessageX962Sha384,
    /// `ecdsaSignatureDigestX962` (any digest length the curve allows): `CKM_ECDSA`, DER.
    EcdsaDigestX962,
    /// `ecdsaSignatureRFC4754`: `CKM_ECDSA` on a digest, raw `r ‖ s`.
    EcdsaRfc4754,
    /// `rsaSignatureMessagePKCS1v15SHA256`: `CKM_SHA256_RSA_PKCS`.
    RsaMessagePkcs1v15Sha256,
    /// `rsaSignatureDigestPKCS1v15SHA256`: a SHA-256 digest, sent as its DigestInfo under
    /// `CKM_RSA_PKCS`.
    RsaDigestPkcs1v15Sha256,
    /// `rsaSignatureDigestPKCS1v15Raw`: the caller's DigestInfo (or raw input, for an `auth`
    /// key) under `CKM_RSA_PKCS`.
    RsaDigestPkcs1v15Raw,
    /// `rsaEncryptionOAEPSHA256`: `CKM_RSA_PKCS_OAEP` (SHA-256, MGF1-SHA256, no label).
    RsaEncryptionOaepSha256,
    /// `ecdhKeyExchangeStandard`: `CKM_ECDH1_DERIVE` with `CKD_NULL`, the whole shared secret.
    EcdhKeyExchangeStandard,
}

impl KeychainAlgorithm {
    pub const ALL: [KeychainAlgorithm; 9] = [
        KeychainAlgorithm::EcdsaMessageX962Sha256,
        KeychainAlgorithm::EcdsaMessageX962Sha384,
        KeychainAlgorithm::EcdsaDigestX962,
        KeychainAlgorithm::EcdsaRfc4754,
        KeychainAlgorithm::RsaMessagePkcs1v15Sha256,
        KeychainAlgorithm::RsaDigestPkcs1v15Sha256,
        KeychainAlgorithm::RsaDigestPkcs1v15Raw,
        KeychainAlgorithm::RsaEncryptionOaepSha256,
        KeychainAlgorithm::EcdhKeyExchangeStandard,
    ];

    /// The operation and mechanism this algorithm asks for on a key of `alg`.
    pub fn mechanism(self, alg: Algorithm) -> Result<(Op, Mechanism)> {
        use KeychainAlgorithm::*;
        Ok(match self {
            EcdsaMessageX962Sha256 => (Op::Sign, Mechanism::EcdsaSha256),
            EcdsaMessageX962Sha384 => (Op::Sign, Mechanism::EcdsaSha384),
            EcdsaDigestX962 | EcdsaRfc4754 => (Op::Sign, Mechanism::Ecdsa),
            RsaMessagePkcs1v15Sha256 => (Op::Sign, Mechanism::Sha256RsaPkcs),
            RsaDigestPkcs1v15Sha256 | RsaDigestPkcs1v15Raw => (Op::Sign, Mechanism::RsaPkcs),
            RsaEncryptionOaepSha256 => (Op::Decrypt, Mechanism::RsaPkcsOaep { label: vec![] }),
            EcdhKeyExchangeStandard => {
                let len = alg.ec_field_len().ok_or(Error::MechanismInvalid)?;
                (
                    Op::Derive,
                    Mechanism::ecdh_from_pkcs11(ckm::CKD_NULL, vec![], len as u32)?,
                )
            }
        })
    }

    /// Whether a key can do this at all: the answer to CryptoTokenKit's `supports`. Only the
    /// curves the keychain has (no X25519).
    pub fn supports(self, key: KeyUse) -> bool {
        if self == KeychainAlgorithm::EcdhKeyExchangeStandard && key.algorithm == Algorithm::X25519
        {
            return false;
        }
        self.mechanism(key.algorithm)
            .and_then(|(op, m)| check_key_mechanism(key, op, &m))
            .is_ok()
    }

    /// The request's input for the caller's data. Only `rsaSignatureDigestPKCS1v15SHA256`
    /// changes it: the SHA-256 digest becomes its DigestInfo.
    pub fn input(self, data: &[u8]) -> Result<Vec<u8>> {
        if self == KeychainAlgorithm::RsaDigestPkcs1v15Sha256 {
            if data.len() != 32 {
                return Err(Error::DataLenRange);
            }
            let mut v = relay_core::padding::SHA256_DIGEST_INFO_PREFIX.to_vec();
            v.extend_from_slice(data);
            return Ok(v);
        }
        Ok(data.to_vec())
    }

    /// The opened result in this algorithm's format: X9.62 DER for the X9.62 ECDSA
    /// algorithms (the request returns `r ‖ s`), unchanged otherwise.
    pub fn output(self, alg: Algorithm, result: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
        use KeychainAlgorithm::*;
        if !matches!(
            self,
            EcdsaMessageX962Sha256 | EcdsaMessageX962Sha384 | EcdsaDigestX962
        ) {
            return Ok(result);
        }
        let bad = |e: String| Error::Crypto(format!("ECDSA signature: {e}"));
        let der = match alg {
            Algorithm::P256 => p256::ecdsa::Signature::from_slice(&result)
                .map_err(|e| bad(e.to_string()))?
                .to_der()
                .as_bytes()
                .to_vec(),
            Algorithm::P384 => p384::ecdsa::Signature::from_slice(&result)
                .map_err(|e| bad(e.to_string()))?
                .to_der()
                .as_bytes()
                .to_vec(),
            other => return Err(bad(format!("not an ECDSA key ({})", other.as_str()))),
        };
        Ok(Zeroizing::new(der))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_core::keys::Role;
    use KeychainAlgorithm::*;

    fn supported(key: KeyUse) -> Vec<KeychainAlgorithm> {
        KeychainAlgorithm::ALL
            .into_iter()
            .filter(|a| a.supports(key))
            .collect()
    }

    #[test]
    fn supports_follows_the_core_check() {
        use Algorithm::*;
        assert_eq!(
            supported(KeyUse::plain(Role::Sign, P256)),
            [EcdsaMessageX962Sha256]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Sign, P384)),
            [EcdsaMessageX962Sha384]
        );
        assert_eq!(
            supported(KeyUse {
                accepts_digest: true,
                ..KeyUse::plain(Role::Sign, P256)
            }),
            [EcdsaMessageX962Sha256, EcdsaDigestX962, EcdsaRfc4754]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Sign, Rsa2048)),
            [RsaMessagePkcs1v15Sha256]
        );
        assert_eq!(
            supported(KeyUse {
                accepts_digest: true,
                ..KeyUse::plain(Role::Sign, Rsa4096)
            }),
            [
                RsaMessagePkcs1v15Sha256,
                RsaDigestPkcs1v15Sha256,
                RsaDigestPkcs1v15Raw
            ]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Auth, P256)),
            [EcdsaDigestX962, EcdsaRfc4754]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Auth, Rsa2048)),
            [RsaDigestPkcs1v15Sha256, RsaDigestPkcs1v15Raw]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Encrypt, Rsa2048)),
            [RsaEncryptionOaepSha256]
        );
        assert_eq!(
            supported(KeyUse::plain(Role::Encrypt, P384)),
            [EcdhKeyExchangeStandard]
        );
        assert!(supported(KeyUse::plain(Role::Encrypt, X25519)).is_empty());
        assert!(supported(KeyUse::plain(Role::Sign, Ed25519)).is_empty());
        assert!(supported(KeyUse::plain(Role::Attest, P256)).is_empty());
    }

    #[test]
    fn inputs_and_outputs() {
        let d = [7u8; 32];
        let di = RsaDigestPkcs1v15Sha256.input(&d).unwrap();
        assert_eq!(
            relay_core::mechanism::parse_digest_info(&di).map(|(_, x)| x.to_vec()),
            Some(d.to_vec())
        );
        assert_eq!(
            RsaDigestPkcs1v15Sha256.input(&d[..20]),
            Err(Error::DataLenRange)
        );
        assert_eq!(EcdsaDigestX962.input(&d).unwrap(), d);

        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&d).unwrap();
        let rs = Zeroizing::new(sig.to_bytes().to_vec());
        let der = EcdsaDigestX962.output(Algorithm::P256, rs.clone()).unwrap();
        assert_eq!(p256::ecdsa::Signature::from_der(&der).unwrap(), sig);
        assert_eq!(
            *EcdsaRfc4754.output(Algorithm::P256, rs.clone()).unwrap(),
            *rs
        );
        assert!(
            EcdsaDigestX962.output(Algorithm::P384, rs).is_err(),
            "wrong length"
        );
        assert_eq!(
            EcdhKeyExchangeStandard
                .mechanism(Algorithm::P384)
                .unwrap()
                .1,
            Mechanism::ecdh_from_pkcs11(ckm::CKD_NULL, vec![], 48).unwrap()
        );
    }
}
