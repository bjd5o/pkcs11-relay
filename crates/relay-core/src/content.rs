//! What the approval screen shows (MVP: hex and hash). Verified facts and the requester's
//! claims are kept in separate fields so a UI cannot blur them. Decoders for CSRs, git objects
//! and SSH come later behind the same type.

use sha2::{Digest, Sha256};

use crate::mechanism::{parse_digest_info, DigestAlgorithm, Mechanism};
use crate::request::{RequestContext, VerifiedRequest};

/// Bytes of input shown as hex before truncation.
pub const PREVIEW_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalView {
    // Checked by the approver against its pairing record and the manifest.
    pub client_id: String,
    pub key_label: String,
    pub key_role: &'static str,
    pub token: String,
    pub op: &'static str,
    pub mechanism: &'static str,
    pub seconds_left: u64,
    // Computed by the approver from the input itself.
    pub input_len: usize,
    pub input_sha256: String,
    pub input_preview_hex: String,
    pub input_truncated: bool,
    /// Set when the input is a digest the requester computed (`CKM_ECDSA`, `CKM_RSA_PKCS`):
    /// the screen shows it in full and says the content can't be shown (spec: Approver).
    pub digest: Option<DigestView>,
    /// The requester's own claims: host, purpose, consumer. Unverified.
    pub claims: RequestContext,
}

/// A digest to show in full, so it can be compared with a hash computed elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestView {
    /// The digest itself, lowercase hex: for a `DigestInfo`, the digest inside it.
    pub hex: String,
    pub algorithm: Option<DigestAlgorithm>,
    /// How `algorithm` is known.
    pub source: Option<DigestSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestSource {
    /// Named by the input's `DigestInfo`.
    DigestInfo,
    /// Guessed from the digest's length; another hash of that length would look the same.
    Length,
}

impl DigestSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DigestSource::DigestInfo => "digest_info",
            DigestSource::Length => "length",
        }
    }
}

/// The digest view of a digest mechanism's input; `None` for message mechanisms.
pub fn digest_view(mechanism: &Mechanism, input: &[u8]) -> Option<DigestView> {
    match mechanism {
        Mechanism::RsaPkcs => Some(match parse_digest_info(input) {
            Some((alg, digest)) => DigestView {
                hex: hex::encode(digest),
                algorithm: Some(alg),
                source: Some(DigestSource::DigestInfo),
            },
            // An auth key may be given anything; show all of it.
            None => DigestView {
                hex: hex::encode(input),
                algorithm: None,
                source: None,
            },
        }),
        Mechanism::Ecdsa => {
            let algorithm = DigestAlgorithm::by_length(input.len());
            Some(DigestView {
                hex: hex::encode(input),
                algorithm,
                source: algorithm.map(|_| DigestSource::Length),
            })
        }
        _ => None,
    }
}

pub fn approval_view(v: &VerifiedRequest, now: u64) -> ApprovalView {
    let f = &v.request.fields;
    let shown = &f.input[..f.input.len().min(PREVIEW_LEN)];
    ApprovalView {
        client_id: f.client_id.clone(),
        key_label: v.key.label.clone(),
        key_role: v.key.role.as_str(),
        token: v.key.token.clone(),
        op: f.op.as_str(),
        mechanism: f.mechanism.name(),
        seconds_left: f.expires_at.saturating_sub(now),
        input_len: f.input.len(),
        input_sha256: hex::encode(Sha256::digest(&f.input)),
        input_preview_hex: hex::encode(shown),
        input_truncated: f.input.len() > PREVIEW_LEN,
        digest: digest_view(&f.mechanism, &f.input),
        claims: f.context.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_shown_in_full_with_their_algorithm() {
        let mut di = crate::padding::SHA256_DIGEST_INFO_PREFIX.to_vec();
        di.extend([0xcd; 32]);
        let v = digest_view(&Mechanism::RsaPkcs, &di).unwrap();
        assert_eq!(v.hex, "cd".repeat(32));
        assert_eq!(v.algorithm, Some(DigestAlgorithm::Sha256));
        assert_eq!(v.source, Some(DigestSource::DigestInfo));

        let raw = digest_view(&Mechanism::RsaPkcs, &[1, 2, 3]).unwrap();
        assert_eq!(
            (raw.hex.as_str(), raw.algorithm, raw.source),
            ("010203", None, None)
        );

        let v = digest_view(&Mechanism::Ecdsa, &[0xee; 64]).unwrap();
        assert_eq!(v.hex.len(), 128, "past PREVIEW_LEN, still whole");
        assert_eq!(v.algorithm, Some(DigestAlgorithm::Sha512));
        assert_eq!(v.source, Some(DigestSource::Length));
        let odd = digest_view(&Mechanism::Ecdsa, &[0xee; 33]).unwrap();
        assert_eq!((odd.algorithm, odd.source), (None, None));

        assert_eq!(digest_view(&Mechanism::EcdsaSha256, &[0; 32]), None);
        assert_eq!(digest_view(&Mechanism::Eddsa, &[0; 32]), None);
    }
}
