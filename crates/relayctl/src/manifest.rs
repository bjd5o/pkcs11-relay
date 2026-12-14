//! `relayctl manifest`: edit, sign and verify the trust manifest. Parsing and every check are
//! `relay-core`'s (`ManifestDraft`, `verify_manifest`).

use std::path::{Path, PathBuf};
use std::process::Command;

use relay_core::certificates::{verify_key_certificates, ChainSummary};
use relay_core::hw_attestation::{certificates_from_pem, HardwareAttestation};
use relay_core::manifest::{DraftKey, ManifestDraft, PgpSecretKey};
use relay_core::{verify_manifest, Fingerprint, Manifest, ManifestSigner, PublicKey, Role};

use crate::util::{now, utc, write};

pub fn sig_path(manifest: &Path) -> PathBuf {
    let mut s = manifest.as_os_str().to_owned();
    s.push(".asc");
    PathBuf::from(s)
}

fn load(path: &Path) -> Result<ManifestDraft, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    ManifestDraft::from_json(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn save(path: &Path, d: &ManifestDraft) -> Result<(), String> {
    write(path, d.to_json().map_err(|e| e.to_string())?)
}

/// Start an empty manifest. Signing bumps the version, so the first signed copy is version 2.
pub fn init(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} exists", path.display()));
    }
    let t = now();
    save(
        path,
        &ManifestDraft {
            version: 1,
            issued_at: t,
            valid_until: t + 86_400,
            keys: Vec::new(),
            ..Default::default()
        },
    )
}

pub fn add(
    path: &Path,
    key: PublicKey,
    hardware_attestation: Option<HardwareAttestation>,
    role: Role,
    label: &str,
    id_hex: &str,
    token: &str,
) -> Result<Fingerprint, String> {
    let mut d = load(path)?;
    let id = hex::decode(id_hex).map_err(|_| "id must be hex".to_string())?;
    let fp = key.fingerprint().clone();
    d.keys.push(DraftKey {
        role,
        label: label.into(),
        id,
        token: token.into(),
        public_key: key,
        certificates: Vec::new(),
        accepts_digest: false,
        hardware_attestation,
    });
    // to_json re-validates everything: roles, algorithms, duplicates.
    save(path, &d)?;
    Ok(fp)
}

/// Change the manifest's device policy (wire-format §9.2).
pub fn set(
    path: &Path,
    require_hardware_attestation: Option<bool>,
    max_attestation_window_secs: Option<u64>,
    max_client_grant_window_secs: Option<u64>,
) -> Result<(), String> {
    let mut d = load(path)?;
    if let Some(r) = require_hardware_attestation {
        d.require_hardware_attestation = r;
    }
    if let Some(w) = max_attestation_window_secs {
        d.max_attestation_window_secs = w;
    }
    if let Some(w) = max_client_grant_window_secs {
        d.max_client_grant_window_secs = w;
    }
    save(path, &d)
}

/// Which revocation list of the manifest (wire-format §9.2).
pub enum Revoked {
    Clients,
    Devices,
}

/// Add a fingerprint to `revoked_clients` or `revoked_devices`, or take it off with `remove`.
/// Returns whether the list changed.
pub fn revoke(path: &Path, list: Revoked, fingerprint: &str, remove: bool) -> Result<bool, String> {
    let fp = relay_core::Fingerprint::parse(fingerprint).map_err(|e| e.to_string())?;
    let mut d = load(path)?;
    let l = match list {
        Revoked::Clients => &mut d.revoked_clients,
        Revoked::Devices => &mut d.revoked_devices,
    };
    let had = l.contains(&fp);
    if remove {
        l.retain(|x| x != &fp);
    } else if !had {
        l.push(fp);
        l.sort();
    }
    let changed = had == remove;
    save(path, &d)?;
    Ok(changed)
}

/// Remove keys by fingerprint, or by label (optionally within one token). Returns how many.
pub fn remove(
    path: &Path,
    fingerprint: Option<&str>,
    label: Option<&str>,
    token: Option<&str>,
) -> Result<usize, String> {
    let mut d = load(path)?;
    let before = d.keys.len();
    d.keys.retain(|k| {
        let hit = match (fingerprint, label) {
            (Some(fp), _) => k.public_key.fingerprint().as_str() == fp,
            (None, Some(l)) => k.label == l && token.is_none_or(|t| k.token == t),
            (None, None) => false,
        };
        !hit
    });
    let n = before - d.keys.len();
    if n == 0 {
        return Err("no matching key".into());
    }
    save(path, &d)?;
    Ok(n)
}

/// The one key matching a fingerprint, or a label (within `token` when given).
fn select(
    d: &ManifestDraft,
    fingerprint: Option<&str>,
    label: Option<&str>,
    token: Option<&str>,
) -> Result<usize, String> {
    let hits: Vec<usize> = d
        .keys
        .iter()
        .enumerate()
        .filter(|(_, k)| match (fingerprint, label) {
            (Some(fp), _) => k.public_key.fingerprint().as_str() == fp,
            (None, Some(l)) => k.label == l && token.is_none_or(|t| k.token == t),
            (None, None) => false,
        })
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Ok(*i),
        [] => Err("no matching key".into()),
        _ => Err("more than one key has that label: give --token or --fingerprint".into()),
    }
}

/// What [`add_certificate`] did.
#[derive(Debug)]
pub struct CertificateAdded {
    pub fingerprint: Fingerprint,
    pub label: String,
    /// The key had certificates before; they are replaced.
    pub replaced: bool,
    pub summary: ChainSummary,
    /// A certificate in the chain, or the root, expires before the draft's `valid_until`.
    pub expires_before_valid_until: bool,
}

/// Validate the PEM chain (leaf first, then intermediates) against the PEM root and store it on
/// the manifest key the leaf holds (spec: Enrollment CLI; `relay_core::certificates`).
pub fn add_certificate(
    path: &Path,
    chain_pem: &Path,
    root_pem: &Path,
    now: u64,
) -> Result<CertificateAdded, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let chain = certificates_from_pem(&read(chain_pem)?)
        .map_err(|e| format!("{}: {e}", chain_pem.display()))?;
    let roots = certificates_from_pem(&read(root_pem)?)
        .map_err(|e| format!("{}: {e}", root_pem.display()))?;
    let [root] = roots.as_slice() else {
        return Err(format!(
            "{}: give exactly one root certificate",
            root_pem.display()
        ));
    };
    let Some(leaf) = chain.first() else {
        return Err(format!("{}: no certificates", chain_pem.display()));
    };
    let mut d = load(path)?;
    let leaf_spki = {
        use x509_cert::der::{Decode, Encode};
        x509_cert::Certificate::from_der(leaf)
            .and_then(|c| c.tbs_certificate().subject_public_key_info().to_der())
            .map_err(|e| format!("leaf certificate: {e}"))?
    };
    let i = d
        .keys
        .iter()
        .position(|k| k.public_key.spki() == leaf_spki.as_slice())
        .ok_or("the leaf certificate's key is not in the manifest")?;
    let k = &d.keys[i];
    let summary = verify_key_certificates(k.role, &k.public_key, &chain, root, now)
        .map_err(|e| e.to_string())?;
    let out = CertificateAdded {
        fingerprint: k.public_key.fingerprint().clone(),
        label: k.label.clone(),
        replaced: !k.certificates.is_empty(),
        expires_before_valid_until: summary.not_after < d.valid_until,
        summary,
    };
    d.keys[i].certificates = chain;
    save(path, &d)?;
    Ok(out)
}

/// Take a key's certificates off.
pub fn remove_certificate(
    path: &Path,
    fingerprint: Option<&str>,
    label: Option<&str>,
    token: Option<&str>,
) -> Result<(), String> {
    let mut d = load(path)?;
    let i = select(&d, fingerprint, label, token)?;
    if d.keys[i].certificates.is_empty() {
        return Err(format!("{} has no certificates", d.keys[i].label));
    }
    d.keys[i].certificates.clear();
    save(path, &d)
}

/// Set whether a `sign` key also signs digests (wire-format §9.2 `accepts_digest`).
pub fn set_accepts_digest(
    path: &Path,
    fingerprint: Option<&str>,
    label: Option<&str>,
    token: Option<&str>,
    accepts: bool,
) -> Result<(), String> {
    let mut d = load(path)?;
    let i = select(&d, fingerprint, label, token)?;
    d.keys[i].accepts_digest = accepts;
    // to_json refuses it on anything but an RSA, P-256 or P-384 sign key.
    save(path, &d)
}

/// One line per certificate that has expired at `now`, or expires before `valid_until`.
pub fn expiry_warnings(path: &Path, now: u64) -> Result<Vec<String>, String> {
    use x509_cert::der::Decode;
    let d = load(path)?;
    let mut out = Vec::new();
    for k in &d.keys {
        for c in &k.certificates {
            let Ok(cert) = x509_cert::Certificate::from_der(c) else {
                continue;
            };
            let until = relay_core::certificates::not_after(&cert);
            let who = relay_core::certificates::subject(&cert);
            if until < now {
                out.push(format!("{}: certificate {who} has expired", k.label));
            } else if until < d.valid_until {
                out.push(format!(
                    "{}: certificate {who} expires {}, before the manifest's valid_until {}",
                    k.label,
                    utc(until),
                    utc(d.valid_until)
                ));
            }
        }
    }
    Ok(out)
}

pub fn show(path: &Path, anchors: &crate::hw::Anchors) -> Result<String, String> {
    let d = load(path)?;
    let t = now();
    let mut out = format!(
        "version {}\nissued  {}\nvalid   until {}{}\n",
        d.version,
        utc(d.issued_at),
        utc(d.valid_until),
        if now() > d.valid_until {
            "  (EXPIRED)"
        } else {
            ""
        }
    );
    out.push_str(&format!(
        "hardware attestation {}; attestation window at most {}\n",
        if d.require_hardware_attestation {
            "required"
        } else {
            "not required"
        },
        crate::util::duration(d.max_attestation_window_secs)
    ));
    out.push_str(&format!(
        "client grant window at most {}\n",
        crate::util::duration(d.max_client_grant_window_secs)
    ));
    for (what, list) in [
        ("revoked client", &d.revoked_clients),
        ("revoked device", &d.revoked_devices),
    ] {
        for fp in list {
            out.push_str(&format!("{what}: {fp}\n"));
        }
    }
    for k in &d.keys {
        out.push_str(&format!(
            "  {:<8} {:<9} {:<18} id={:<4} token={:<16} {}\n",
            k.role.as_str(),
            k.public_key.algorithm().as_str(),
            k.label,
            hex::encode(&k.id),
            k.token,
            k.public_key.fingerprint()
        ));
        if k.accepts_digest {
            out.push_str("           accepts digests\n");
        }
        for c in &k.certificates {
            use x509_cert::der::Decode;
            let line = match x509_cert::Certificate::from_der(c) {
                Ok(cert) => {
                    let until = relay_core::certificates::not_after(&cert);
                    format!(
                        "certificate {}, until {}{}",
                        relay_core::certificates::subject(&cert),
                        utc(until),
                        if until < t {
                            "  (EXPIRED)"
                        } else if until < d.valid_until {
                            "  (before valid_until)"
                        } else {
                            ""
                        }
                    )
                }
                Err(e) => format!("certificate unreadable: {e}"),
            };
            out.push_str(&format!("           {line}\n"));
        }
        if let Some(h) = &k.hardware_attestation {
            let line = match relay_core::verify_piv_attestation(
                &h.chain,
                &k.public_key,
                &anchors.roots,
                t,
            ) {
                Ok(a) => format!("attested: {}", crate::hw::describe(&a)),
                Err(e) => format!("attestation INVALID: {e}"),
            };
            out.push_str(&format!("           {line}\n"));
        } else if k.role == Role::Attest {
            out.push_str("           no hardware attestation\n");
        }
    }
    Ok(out)
}

/// How the detached signature is made.
pub enum Signer<'a> {
    /// `gpg --detach-sign` with this key (for example the OpenPGP card's signing key).
    Gpg { key: &'a str, program: &'a str },
    /// A software OpenPGP secret key file (unprotected), e.g. for test setups.
    Software(&'a Path),
}

/// Bump the version, set `issued_at` to now and `valid_until` `valid_days` ahead, write the
/// JSON and its armored detached signature. If `verify_with` is given, the result is then
/// checked exactly as a client would.
pub fn sign(
    path: &Path,
    valid_days: u64,
    signer: Signer<'_>,
    verify_with: Option<(&Path, &relay_core::HardwarePolicy)>,
) -> Result<u64, String> {
    let mut d = load(path)?;
    d.version += 1;
    d.issued_at = now();
    d.valid_until = d.issued_at + valid_days * 86_400;
    let json = d.to_json().map_err(|e| e.to_string())?;
    write(path, &json)?;
    let asc = sig_path(path);
    match signer {
        Signer::Gpg { key, program } => {
            let status = Command::new(program)
                .args([
                    "--yes",
                    "--armor",
                    "--detach-sign",
                    "--digest-algo",
                    "SHA512",
                    "--local-user",
                    key,
                    "--output",
                ])
                .arg(&asc)
                .arg(path)
                .status()
                .map_err(|e| format!("running {program}: {e}"))?;
            if !status.success() {
                return Err(format!("{program} failed ({status})"));
            }
        }
        Signer::Software(secret) => {
            let k = PgpSecretKey::from_bytes(
                &std::fs::read(secret).map_err(|e| format!("{}: {e}", secret.display()))?,
            )
            .map_err(|e| e.to_string())?;
            write(&asc, k.sign_detached(&json).map_err(|e| e.to_string())?)?;
        }
    }
    if let Some((signer, policy)) = verify_with {
        verify(path, &asc, signer, policy, None, 60)?;
    }
    Ok(d.version)
}

/// Check a manifest exactly as clients do (`relay_core::verify_manifest`). `cached` is a
/// previously accepted manifest (with its `.asc`), for the rollback check.
pub fn verify(
    path: &Path,
    sig: &Path,
    signer: &Path,
    policy: &relay_core::HardwarePolicy,
    cached: Option<&Path>,
    skew: u64,
) -> Result<Manifest, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let signer = ManifestSigner::from_bytes(&read(signer)?).map_err(|e| e.to_string())?;
    let t = now();
    let cached = match cached {
        Some(c) => Some(
            verify_manifest(
                &read(c)?,
                &read(&sig_path(c))?,
                &signer,
                policy,
                None,
                t,
                skew,
            )
            .map_err(|e| format!("cached copy: {e}"))?,
        ),
        None => None,
    };
    verify_manifest(
        &read(path)?,
        &read(sig)?,
        &signer,
        policy,
        cached.as_ref(),
        t,
        skew,
    )
    .map_err(|e| format!("{} ({})", e, e.kind()))
}
