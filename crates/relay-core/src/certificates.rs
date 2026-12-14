//! Certificates a manifest key carries for the keychain extension (wire-format §9.2
//! `keys[].certificates`; docs/cryptotokenkit.md, "Certificates").
//!
//! Two levels of checking, neither of which decides trust (that stays with whoever relies on the
//! certificate):
//!
//! - [`check_listed`], at every manifest load: limits, each certificate parses, the leaf holds
//!   the key. No dates, issuers or signatures, so one expired certificate can't invalidate a
//!   whole manifest.
//! - [`verify_key_certificates`], when `relayctl manifest add-certificate` adds a chain: path
//!   validation by `rustls-webpki` anchored at the given root, plus what webpki leaves out.
//!
//! What webpki 0.103 checks on a general chain: every signature (with [`ALGORITHMS`]), the
//! validity of every certificate except the anchor, CA basic constraints and path length on
//! issuers, that the leaf isn't a CA, unknown critical extensions, and name constraints of the
//! anchor and every intermediate. Of the name-constraint types it checks dNSName and iPAddress
//! against the subjectAltName; it refuses every directoryName constraint; and it checks the
//! others (rfc822Name, URI, otherName, …) only against names of the same type in the
//! subjectAltName, never against an email address in the subject. So here an issuer's name
//! constraints may only hold dNSName and iPAddress subtrees, and anything else is refused as a
//! type that can't be checked. webpki also ignores key usage: issuers here must allow
//! `keyCertSign` when they say, and the leaf's key usage must fit the key's role. The anchor's
//! own validity is checked here too.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{KeyUsage, KeyUsages, NameConstraints};
use x509_cert::Certificate;

use crate::error::{Error, Result};
use crate::keys::{PublicKey, Role};

/// Most certificates on one key.
pub const MAX_CERTIFICATES: usize = 4;
/// Largest certificate, DER.
pub const MAX_CERTIFICATE_LEN: usize = 2048;

/// The signature algorithms accepted in a chain. Wider than the hardware attestation list:
/// the CA is the key owner's choice. SHA-1 and RSA under 2048 bits are left out.
static ALGORITHMS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P256_SHA384,
    webpki::aws_lc_rs::ECDSA_P256_SHA512,
    webpki::aws_lc_rs::ECDSA_P384_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
    webpki::aws_lc_rs::ECDSA_P384_SHA512,
    webpki::aws_lc_rs::ECDSA_P521_SHA256,
    webpki::aws_lc_rs::ECDSA_P521_SHA384,
    webpki::aws_lc_rs::ECDSA_P521_SHA512,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    webpki::aws_lc_rs::ED25519,
    webpki::aws_lc_rs::ML_DSA_65,
    webpki::aws_lc_rs::ML_DSA_87,
];

/// The structural rules of `keys[].certificates` (wire-format §9.2), checked at every load:
/// only on `sign`, `auth` and `encrypt` keys; 1–4 certificates of 1–2048 bytes, no duplicates;
/// each parses; the leaf's SubjectPublicKeyInfo equals `public_key` byte for byte.
pub fn check_listed(
    role: Role,
    public_key: &PublicKey,
    certs: &[Vec<u8>],
) -> std::result::Result<(), String> {
    if role == Role::Attest {
        return Err("certificates are not allowed on attest keys".into());
    }
    if certs.is_empty() || certs.len() > MAX_CERTIFICATES {
        return Err(format!(
            "certificates must hold 1-{MAX_CERTIFICATES} certificates"
        ));
    }
    for (i, c) in certs.iter().enumerate() {
        if c.is_empty() || c.len() > MAX_CERTIFICATE_LEN {
            return Err(format!(
                "certificate {} must be 1-{MAX_CERTIFICATE_LEN} bytes",
                i + 1
            ));
        }
        if certs[..i].contains(c) {
            return Err(format!("certificate {} is a duplicate", i + 1));
        }
        Certificate::from_der(c)
            .map_err(|e| format!("certificate {} doesn't parse: {e}", i + 1))?;
    }
    let leaf = Certificate::from_der(&certs[0]).expect("parsed above");
    let spki = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| format!("leaf certificate: {e}"))?;
    if spki != public_key.spki() {
        return Err("the leaf certificate holds a different key".into());
    }
    Ok(())
}

/// What a validated chain looks like, for `relayctl` to print and warn about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSummary {
    /// Subjects, leaf first, then intermediates, then the root.
    pub subjects: Vec<String>,
    /// The earliest `notAfter` among the chain and the root, Unix seconds.
    pub not_after: u64,
}

fn invalid(m: impl Into<String>) -> Error {
    Error::CertificateChainInvalid(m.into())
}

/// Accept any extended key usage, or none: not every key is meant for TLS or S/MIME.
struct AnyEku;

impl ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> std::result::Result<(), webpki::Error> {
        for id in iter {
            id?;
        }
        Ok(())
    }
}

/// The chain a keychain token presents for a key at `now` (docs/cryptotokenkit.md,
/// "Certificates"): the manifest's certificates, leaf first, or none when the leaf has expired
/// or can't be read. The extension then publishes a bare key.
pub fn presentable(certificates: &[Vec<u8>], now: u64) -> &[Vec<u8>] {
    let Some(leaf) = certificates.first() else {
        return &[];
    };
    match Certificate::from_der(leaf) {
        Ok(c) if now <= not_after(&c) => certificates,
        _ => &[],
    }
}

/// A certificate's subject, for messages.
pub fn subject(cert: &Certificate) -> String {
    cert.tbs_certificate().subject().to_string()
}

/// A certificate's `notAfter`, Unix seconds.
pub fn not_after(cert: &Certificate) -> u64 {
    cert.tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs()
}

fn not_before(cert: &Certificate) -> u64 {
    cert.tbs_certificate()
        .validity()
        .not_before
        .to_unix_duration()
        .as_secs()
}

fn key_usage(cert: &Certificate) -> Result<Option<KeyUsage>> {
    let Some(exts) = cert.tbs_certificate().extensions() else {
        return Ok(None);
    };
    let ku = x509_cert::der::oid::db::rfc5280::ID_CE_KEY_USAGE;
    match exts.iter().find(|e| e.extn_id == ku) {
        Some(e) => KeyUsage::from_der(e.extn_value.as_bytes())
            .map(Some)
            .map_err(|err| invalid(format!("{}: key usage doesn't parse: {err}", subject(cert)))),
        None => Ok(None),
    }
}

/// Refuse name constraints webpki can't check (module docs).
fn check_name_constraints(cert: &Certificate) -> Result<()> {
    let Some(exts) = cert.tbs_certificate().extensions() else {
        return Ok(());
    };
    let nc_oid = x509_cert::der::oid::db::rfc5280::ID_CE_NAME_CONSTRAINTS;
    for e in exts.iter().filter(|e| e.extn_id == nc_oid) {
        let who = subject(cert);
        let nc = NameConstraints::from_der(e.extn_value.as_bytes())
            .map_err(|err| invalid(format!("{who}: name constraints can't be read: {err}")))?;
        let subtrees = nc
            .permitted_subtrees
            .iter()
            .flatten()
            .chain(nc.excluded_subtrees.iter().flatten());
        for s in subtrees {
            let kind = match &s.base {
                GeneralName::DnsName(_) | GeneralName::IpAddress(_) => None,
                GeneralName::Rfc822Name(_) => Some("rfc822Name (email)"),
                GeneralName::UniformResourceIdentifier(_) => Some("uniformResourceIdentifier"),
                GeneralName::DirectoryName(_) => Some("directoryName"),
                GeneralName::OtherName(_) => Some("otherName"),
                GeneralName::EdiPartyName(_) => Some("ediPartyName"),
                GeneralName::RegisteredId(_) => Some("registeredID"),
            };
            if let Some(kind) = kind {
                return Err(invalid(format!(
                    "{who}: a {kind} name constraint can't be checked"
                )));
            }
            if s.minimum != 0 || s.maximum.is_some() {
                return Err(invalid(format!(
                    "{who}: name constraints with minimum or maximum can't be checked"
                )));
            }
        }
    }
    Ok(())
}

/// Validate the chain `relayctl manifest add-certificate` adds to a key (wire-format §9.2, spec:
/// Enrollment CLI): the structural rules, then a path from the leaf through every given
/// intermediate to `root`, valid at `now`, with the checks the module docs list. `chain` is the
/// leaf first, then intermediates; the root is not part of it.
pub fn verify_key_certificates(
    role: Role,
    public_key: &PublicKey,
    chain: &[Vec<u8>],
    root: &[u8],
    now: u64,
) -> Result<ChainSummary> {
    check_listed(role, public_key, chain).map_err(invalid)?;
    if chain.iter().any(|c| c == root) {
        return Err(invalid(
            "the root is in the chain: give it with --ca and leave it out of the chain",
        ));
    }
    let root_cert =
        Certificate::from_der(root).map_err(|e| invalid(format!("root doesn't parse: {e}")))?;
    let certs: Vec<Certificate> = chain
        .iter()
        .map(|c| Certificate::from_der(c).expect("checked by check_listed"))
        .collect();

    // The anchor's dates: webpki doesn't look at them.
    if now < not_before(&root_cert) || now > not_after(&root_cert) {
        return Err(invalid(format!(
            "root {} is not valid now",
            subject(&root_cert)
        )));
    }
    // Issuers: name-constraint types webpki checks, and keyCertSign when key usage is present.
    for c in certs[1..].iter().chain(std::iter::once(&root_cert)) {
        check_name_constraints(c)?;
        if let Some(ku) = key_usage(c)? {
            if !ku.key_cert_sign() {
                return Err(invalid(format!(
                    "{}: its key usage doesn't allow signing certificates",
                    subject(c)
                )));
            }
        }
    }
    // The leaf's key usage fits the role. Absent key usage means no restriction (RFC 5280).
    if let Some(ku) = key_usage(&certs[0])? {
        let fits = match role {
            Role::Sign | Role::Auth => ku.digital_signature(),
            Role::Encrypt => ku.0.contains(KeyUsages::KeyEncipherment) || ku.key_agreement(),
            Role::Attest => false,
        };
        if !fits {
            let need = match role {
                Role::Encrypt => "keyEncipherment or keyAgreement",
                _ => "digitalSignature",
            };
            return Err(invalid(format!(
                "the leaf's key usage lacks {need}, which a {} key needs",
                role.as_str()
            )));
        }
    }

    // Path validation.
    let root_der = CertificateDer::from(root);
    let anchor = webpki::anchor_from_trusted_cert(&root_der)
        .map_err(|e| invalid(format!("root unusable as a trust anchor: {e:?}")))?;
    let leaf_der = CertificateDer::from(chain[0].as_slice());
    let leaf = EndEntityCert::try_from(&leaf_der)
        .map_err(|e| invalid(format!("leaf certificate: {e:?}")))?;
    let intermediates: Vec<CertificateDer<'_>> = chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let anchors = [anchor];
    let path = leaf
        .verify_for_usage(
            ALGORITHMS,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
            AnyEku,
            None,
            None,
        )
        .map_err(|e| invalid(format!("path validation failed: {}", describe(&e))))?;
    let used: Vec<Vec<u8>> = path
        .intermediate_certificates()
        .map(|c| c.der().as_ref().to_vec())
        .collect();
    for (i, c) in chain[1..].iter().enumerate() {
        if !used.contains(c) {
            return Err(invalid(format!(
                "certificate {} ({}) is not on the path from the leaf to the root",
                i + 2,
                subject(&certs[i + 1])
            )));
        }
    }

    let mut subjects: Vec<String> = certs.iter().map(subject).collect();
    subjects.push(subject(&root_cert));
    let earliest = certs
        .iter()
        .chain(std::iter::once(&root_cert))
        .map(not_after)
        .min()
        .expect("at least the leaf and the root");
    Ok(ChainSummary {
        subjects,
        not_after: earliest,
    })
}

/// webpki's error in words.
fn describe(e: &webpki::Error) -> String {
    use webpki::Error::*;
    match e {
        UnknownIssuer => "no path to the root (wrong issuer or a missing intermediate)".into(),
        InvalidSignatureForPublicKey => "a signature doesn't verify".into(),
        CertExpired { .. } => "a certificate has expired".into(),
        CertNotValidYet { .. } => "a certificate is not valid yet".into(),
        EndEntityUsedAsCa => "an issuer is not a CA (basic constraints)".into(),
        CaUsedAsEndEntity => "the leaf is a CA certificate".into(),
        PathLenConstraintViolated => "an issuer's path length is exceeded".into(),
        NameConstraintViolation => "a name is outside an issuer's name constraints".into(),
        UnsupportedCriticalExtension => "a critical extension that can't be checked".into(),
        UnsupportedSignatureAlgorithmContext(_)
        | UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | SignatureAlgorithmMismatch => "a signature algorithm that isn't accepted".into(),
        other => format!("{other:?}"),
    }
}

/// Chains for tests: a root, intermediates and leaves for any public key, with the options the
/// refusal tests need. P-256 issuers.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use std::str::FromStr;
    use std::time::{Duration, SystemTime};

    use x509_cert::builder::{profile::BuilderProfile, Builder, CertificateBuilder};
    use x509_cert::der::asn1::{Ia5String, OctetString};
    use x509_cert::der::flagset::FlagSet;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{
        BasicConstraints, KeyUsage, KeyUsages, NameConstraints, SubjectAltName,
    };
    use x509_cert::ext::Extension;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::{Time, Validity};

    /// 2024-01-01.
    pub const NOT_BEFORE: u64 = 1_704_067_200;
    /// 2099-01-01.
    pub const NOT_AFTER: u64 = 4_070_908_800;

    pub struct TestCa {
        key: p256::ecdsa::SigningKey,
        name: Name,
        pub cert: Vec<u8>,
    }

    #[derive(Clone)]
    pub struct CaOptions {
        /// Basic constraints `cA`.
        pub ca: bool,
        pub path_len: Option<u8>,
        /// `None` leaves out key usage.
        pub key_usage: Option<FlagSet<KeyUsages>>,
        pub name_constraints: Option<NameConstraints>,
        pub not_before: u64,
        pub not_after: u64,
    }

    impl Default for CaOptions {
        fn default() -> Self {
            CaOptions {
                ca: true,
                path_len: None,
                key_usage: Some(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                name_constraints: None,
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
            }
        }
    }

    #[derive(Clone)]
    pub struct LeafOptions {
        /// `None` leaves out key usage.
        pub key_usage: Option<FlagSet<KeyUsages>>,
        /// subjectAltName entries; none leaves the extension out.
        pub sans: Vec<GeneralName>,
        pub not_before: u64,
        pub not_after: u64,
    }

    impl Default for LeafOptions {
        fn default() -> Self {
            LeafOptions {
                key_usage: Some(KeyUsages::DigitalSignature.into()),
                sans: Vec::new(),
                not_before: NOT_BEFORE,
                not_after: NOT_AFTER,
            }
        }
    }

    pub fn dns(name: &str) -> GeneralName {
        GeneralName::DnsName(Ia5String::new(name).expect("IA5"))
    }

    pub fn email(addr: &str) -> GeneralName {
        GeneralName::Rfc822Name(Ia5String::new(addr).expect("IA5"))
    }

    /// Permitted subtrees only.
    pub fn permitted(names: Vec<GeneralName>) -> NameConstraints {
        NameConstraints {
            permitted_subtrees: Some(
                names
                    .into_iter()
                    .map(|base| GeneralSubtree {
                        base,
                        minimum: 0,
                        maximum: None,
                    })
                    .collect(),
            ),
            excluded_subtrees: None,
        }
    }

    fn ext(oid: &str, critical: bool, value: Vec<u8>) -> Extension {
        Extension {
            extn_id: x509_cert::der::oid::ObjectIdentifier::new_unwrap(oid),
            critical,
            extn_value: OctetString::new(value).expect("octet string"),
        }
    }

    struct Profile {
        issuer: Name,
        subject: Name,
        extensions: Vec<Extension>,
    }

    impl BuilderProfile for Profile {
        fn get_issuer(&self, _subject: &Name) -> Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            _tbs: &x509_cert::TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            Ok(self.extensions.clone())
        }
    }

    fn time(secs: u64) -> Time {
        Time::try_from(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)).expect("time")
    }

    fn new_key() -> p256::ecdsa::SigningKey {
        <p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate_from_rng(
            &mut rand_core::UnwrapErr(getrandom::SysRng),
        )
    }

    fn spki_of(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        p256::pkcs8::EncodePublicKey::to_public_key_der(key.verifying_key())
            .expect("spki")
            .into_vec()
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        issuer_name: &Name,
        issuer_key: &p256::ecdsa::SigningKey,
        subject: Name,
        subject_spki: &[u8],
        not_before: u64,
        not_after: u64,
        extensions: Vec<Extension>,
    ) -> Vec<u8> {
        let serial = SerialNumber::new(&{
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("random");
            b[0] &= 0x7f;
            b[0] |= 0x01;
            b
        })
        .expect("serial");
        let profile = Profile {
            issuer: issuer_name.clone(),
            subject,
            extensions,
        };
        let spki = SubjectPublicKeyInfoOwned::from_der(subject_spki).expect("spki");
        CertificateBuilder::new(
            profile,
            serial,
            Validity::new(time(not_before), time(not_after)),
            spki,
        )
        .expect("builder")
        .build::<_, p256::ecdsa::DerSignature>(issuer_key)
        .expect("certificate")
        .to_der()
        .expect("DER")
    }

    fn ca_extensions(o: &CaOptions) -> Vec<Extension> {
        let mut v = vec![ext(
            "2.5.29.19",
            true,
            BasicConstraints {
                ca: o.ca,
                path_len_constraint: o.path_len,
            }
            .to_der()
            .expect("basic constraints"),
        )];
        if let Some(ku) = o.key_usage {
            v.push(ext("2.5.29.15", true, KeyUsage(ku).to_der().expect("ku")));
        }
        if let Some(nc) = &o.name_constraints {
            v.push(ext("2.5.29.30", true, nc.to_der().expect("nc")));
        }
        v
    }

    fn name(cn: &str) -> Name {
        Name::from_str(&format!("CN={cn}")).expect("name")
    }

    impl TestCa {
        /// A self-signed root.
        pub fn root(cn: &str, o: CaOptions) -> Self {
            let key = new_key();
            let n = name(cn);
            let cert = issue(
                &n,
                &key,
                n.clone(),
                &spki_of(&key),
                o.not_before,
                o.not_after,
                ca_extensions(&o),
            );
            TestCa { key, name: n, cert }
        }

        /// An intermediate (or, with `ca: false`, a non-CA that signs anyway).
        pub fn issue_ca(&self, cn: &str, o: CaOptions) -> TestCa {
            let key = new_key();
            let n = name(cn);
            let cert = issue(
                &self.name,
                &self.key,
                n.clone(),
                &spki_of(&key),
                o.not_before,
                o.not_after,
                ca_extensions(&o),
            );
            TestCa { key, name: n, cert }
        }

        /// A leaf for `spki`.
        pub fn issue_leaf(&self, cn: &str, spki: &[u8], o: LeafOptions) -> Vec<u8> {
            let mut exts = vec![ext(
                "2.5.29.19",
                true,
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()
                .expect("basic constraints"),
            )];
            if let Some(ku) = o.key_usage {
                exts.push(ext("2.5.29.15", true, KeyUsage(ku).to_der().expect("ku")));
            }
            if !o.sans.is_empty() {
                exts.push(ext(
                    "2.5.29.17",
                    false,
                    SubjectAltName(o.sans.clone()).to_der().expect("san"),
                ));
            }
            issue(
                &self.name,
                &self.key,
                name(cn),
                spki,
                o.not_before,
                o.not_after,
                exts,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::signing::SoftwareKey;
    use x509_cert::ext::pkix::KeyUsages;

    const NOW: u64 = 1_800_000_000;

    struct Setup {
        root: TestCa,
        inter: TestCa,
        key: PublicKey,
    }

    fn setup() -> Setup {
        let root = TestCa::root("Test Root", CaOptions::default());
        let inter = root.issue_ca("Test Intermediate", CaOptions::default());
        Setup {
            root,
            inter,
            key: SoftwareKey::generate_p256().public_key(),
        }
    }

    fn check(
        s: &Setup,
        role: Role,
        chain: &[Vec<u8>],
    ) -> std::result::Result<ChainSummary, String> {
        verify_key_certificates(role, &s.key, chain, &s.root.cert, NOW).map_err(|e| e.to_string())
    }

    fn refused(r: std::result::Result<ChainSummary, String>, want: &str) {
        match r {
            Ok(_) => panic!("accepted; wanted a refusal with {want:?}"),
            Err(e) => assert!(e.contains(want), "{e:?} doesn't say {want:?}"),
        }
    }

    #[test]
    fn a_token_presents_the_chain_until_its_leaf_expires() {
        let s = setup();
        let leaf = s.inter.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                not_after: NOW + 1000,
                ..Default::default()
            },
        );
        let chain = vec![leaf, s.inter.cert.clone()];
        assert_eq!(presentable(&chain, NOW), &chain[..]);
        assert_eq!(presentable(&chain, NOW + 1000), &chain[..]);
        assert!(presentable(&chain, NOW + 1001).is_empty(), "expired leaf");
        assert!(
            presentable(&[vec![0x30, 0x00]], NOW).is_empty(),
            "unreadable leaf"
        );
        assert!(presentable(&[], NOW).is_empty());
    }

    #[test]
    fn a_good_chain_is_accepted_with_its_earliest_expiry() {
        let s = setup();
        let leaf = s.inter.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                not_after: NOW + 1000,
                ..Default::default()
            },
        );
        let sum = check(&s, Role::Sign, &[leaf.clone(), s.inter.cert.clone()]).unwrap();
        assert_eq!(sum.not_after, NOW + 1000);
        assert_eq!(
            sum.subjects,
            ["CN=sign", "CN=Test Intermediate", "CN=Test Root"]
        );
        // A leaf straight under the root, without key usage.
        let leaf = s.root.issue_leaf(
            "bare",
            s.key.spki(),
            LeafOptions {
                key_usage: None,
                ..Default::default()
            },
        );
        check(&s, Role::Auth, &[leaf]).unwrap();
    }

    #[test]
    fn wrong_issuer() {
        let s = setup();
        let other = TestCa::root("Other Root", CaOptions::default());
        let leaf = other.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(check(&s, Role::Sign, &[leaf]), "no path to the root");
        // A missing intermediate.
        let leaf = s
            .inter
            .issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(check(&s, Role::Sign, &[leaf]), "no path to the root");
    }

    #[test]
    fn bad_signature() {
        let s = setup();
        let mut leaf = s
            .inter
            .issue_leaf("sign", s.key.spki(), LeafOptions::default());
        // The last bytes are the signature's s value.
        let n = leaf.len();
        leaf[n - 2] ^= 0x01;
        refused(
            check(&s, Role::Sign, &[leaf, s.inter.cert.clone()]),
            "signature doesn't verify",
        );
    }

    #[test]
    fn issuer_without_ca_basic_constraints() {
        let s = setup();
        let not_ca = s.root.issue_ca(
            "Not a CA",
            CaOptions {
                ca: false,
                key_usage: None,
                ..Default::default()
            },
        );
        let leaf = not_ca.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(
            check(&s, Role::Sign, &[leaf, not_ca.cert.clone()]),
            "not a CA",
        );
    }

    #[test]
    fn issuer_past_its_path_length() {
        let s = setup();
        let inter = s.root.issue_ca(
            "Short",
            CaOptions {
                path_len: Some(0),
                ..Default::default()
            },
        );
        let sub = inter.issue_ca("Sub", CaOptions::default());
        let leaf = sub.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(
            check(
                &s,
                Role::Sign,
                &[leaf, sub.cert.clone(), inter.cert.clone()],
            ),
            "path length",
        );
    }

    #[test]
    fn expired_or_not_yet_valid() {
        let s = setup();
        let leaf = s.inter.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                not_after: NOW - 1,
                ..Default::default()
            },
        );
        refused(
            check(&s, Role::Sign, &[leaf, s.inter.cert.clone()]),
            "expired",
        );
        let old = s.root.issue_ca(
            "Old",
            CaOptions {
                not_after: NOW - 1,
                ..Default::default()
            },
        );
        let leaf = old.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(check(&s, Role::Sign, &[leaf, old.cert.clone()]), "expired");
        let early = s.inter.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                not_before: NOW + 10,
                ..Default::default()
            },
        );
        refused(
            check(&s, Role::Sign, &[early, s.inter.cert.clone()]),
            "not valid yet",
        );
        // An expired root.
        let root = TestCa::root(
            "Expired Root",
            CaOptions {
                not_after: NOW - 1,
                ..Default::default()
            },
        );
        let leaf = root.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(
            verify_key_certificates(Role::Sign, &s.key, &[leaf], &root.cert, NOW)
                .map_err(|e| e.to_string()),
            "not valid now",
        );
    }

    #[test]
    fn a_name_outside_an_issuers_name_constraints() {
        let s = setup();
        let constrained = s.root.issue_ca(
            "Constrained",
            CaOptions {
                name_constraints: Some(permitted(vec![dns("example.org")])),
                ..Default::default()
            },
        );
        let inside = constrained.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                sans: vec![dns("host.example.org")],
                ..Default::default()
            },
        );
        check(&s, Role::Sign, &[inside, constrained.cert.clone()]).unwrap();
        let outside = constrained.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                sans: vec![dns("host.example.com")],
                ..Default::default()
            },
        );
        refused(
            check(&s, Role::Sign, &[outside, constrained.cert.clone()]),
            "outside an issuer's name constraints",
        );
        // On the root itself.
        let root = TestCa::root(
            "Constrained Root",
            CaOptions {
                name_constraints: Some(permitted(vec![dns("example.org")])),
                ..Default::default()
            },
        );
        let outside = root.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                sans: vec![dns("host.example.com")],
                ..Default::default()
            },
        );
        refused(
            verify_key_certificates(Role::Sign, &s.key, &[outside], &root.cert, NOW)
                .map_err(|e| e.to_string()),
            "outside an issuer's name constraints",
        );
    }

    #[test]
    fn a_name_constraint_type_that_cant_be_checked() {
        let s = setup();
        let constrained = s.root.issue_ca(
            "Email Constrained",
            CaOptions {
                name_constraints: Some(permitted(vec![email("example.org")])),
                ..Default::default()
            },
        );
        // Even a leaf with no email name at all: webpki would pass it unchecked.
        let leaf = constrained.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(
            check(&s, Role::Sign, &[leaf, constrained.cert.clone()]),
            "rfc822Name (email) name constraint can't be checked",
        );
    }

    #[test]
    fn key_mismatch() {
        let s = setup();
        let other = SoftwareKey::generate_p256().public_key();
        let leaf = s
            .inter
            .issue_leaf("sign", other.spki(), LeafOptions::default());
        refused(
            check(&s, Role::Sign, &[leaf, s.inter.cert.clone()]),
            "different key",
        );
    }

    #[test]
    fn wrong_key_usage() {
        let s = setup();
        let enc_only = s.inter.issue_leaf(
            "sign",
            s.key.spki(),
            LeafOptions {
                key_usage: Some(KeyUsages::KeyAgreement.into()),
                ..Default::default()
            },
        );
        refused(
            check(&s, Role::Sign, &[enc_only.clone(), s.inter.cert.clone()]),
            "lacks digitalSignature",
        );
        check(&s, Role::Encrypt, &[enc_only, s.inter.cert.clone()]).unwrap();
        let sig_only = s
            .inter
            .issue_leaf("enc", s.key.spki(), LeafOptions::default());
        refused(
            check(&s, Role::Encrypt, &[sig_only, s.inter.cert.clone()]),
            "lacks keyEncipherment or keyAgreement",
        );
        // An issuer whose key usage doesn't allow keyCertSign.
        let no_sign = s.root.issue_ca(
            "No CertSign",
            CaOptions {
                key_usage: Some(KeyUsages::DigitalSignature.into()),
                ..Default::default()
            },
        );
        let leaf = no_sign.issue_leaf("sign", s.key.spki(), LeafOptions::default());
        refused(
            check(&s, Role::Sign, &[leaf, no_sign.cert.clone()]),
            "doesn't allow signing certificates",
        );
    }

    #[test]
    fn extra_or_misplaced_certificates() {
        let s = setup();
        let leaf = s
            .inter
            .issue_leaf("sign", s.key.spki(), LeafOptions::default());
        let stray = s.root.issue_ca("Stray", CaOptions::default());
        refused(
            check(
                &s,
                Role::Sign,
                &[leaf.clone(), s.inter.cert.clone(), stray.cert.clone()],
            ),
            "not on the path",
        );
        refused(
            check(
                &s,
                Role::Sign,
                &[leaf.clone(), s.inter.cert.clone(), s.root.cert.clone()],
            ),
            "the root is in the chain",
        );
        refused(
            check(&s, Role::Attest, &[leaf]),
            "not allowed on attest keys",
        );
    }

    #[test]
    fn structural_rules() {
        let s = setup();
        let leaf = s
            .inter
            .issue_leaf("sign", s.key.spki(), LeafOptions::default());
        assert!(check_listed(Role::Sign, &s.key, std::slice::from_ref(&leaf)).is_ok());
        assert!(check_listed(Role::Sign, &s.key, &[]).is_err());
        let five = vec![leaf.clone(); 1]
            .into_iter()
            .chain((0..4).map(|i| s.root.issue_ca(&format!("I{i}"), CaOptions::default()).cert))
            .collect::<Vec<_>>();
        assert!(check_listed(Role::Sign, &s.key, &five)
            .unwrap_err()
            .contains("1-4"));
        assert!(
            check_listed(Role::Sign, &s.key, &[leaf.clone(), leaf.clone()])
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(check_listed(Role::Sign, &s.key, &[vec![0x30, 0x00]])
            .unwrap_err()
            .contains("doesn't parse"));
        assert!(check_listed(Role::Sign, &s.key, &[vec![0x30; 2049]])
            .unwrap_err()
            .contains("1-2048 bytes"));
    }
}
