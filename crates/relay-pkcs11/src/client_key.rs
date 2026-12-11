//! The provider's client identity key (docs/pqc-plan.md, "The provider's client key").
//!
//! On a Mac or iPad with a Secure Enclave, the first run makes a dual key in the Enclave:
//! P-384 (P-256 if the Enclave refuses P-384) plus ML-DSA-87. The key file then holds the
//! Enclave's wrapped blobs as tagged JSON:
//!
//! ```json
//! {"v":1,"kind":"secure-enclave","classical":"p384","classical_blob":"<b64>",
//!  "mldsa87_blob":"<b64>","public_key":"<b64 dual key>"}
//! ```
//!
//! **Strict modes**, for both kinds of key file. A P-384 blob with one byte flipped panicked the
//! Secure Enclave Processor, and with it the whole Mac (2026-12-07). Nothing in the file can
//! stop someone who can write it, but such a process runs as the user and could hand the
//! Enclave a bad blob itself. What the provider can refuse is a file someone *else* could have
//! written or read: the key file must be owned by the process's user and not readable or
//! writable by group or others, and its directory must be owned by that user (or root) and not
//! writable by group or others. Checked on the open file before its contents are used, and so
//! before any Enclave call.
//!
//! Elsewhere it holds a software dual key as two PKCS#8 PEM blocks, as before. There is no
//! setting: the platform decides. An existing key is never replaced; if the Enclave refuses its
//! blobs, the provider fails with the fix (delete the key file and pair again).

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use relay_core::keys::{require_dual, PublicKey, Signature};
use relay_core::signing::{DeviceSigner, SoftwareKey};
use serde::{Deserialize, Serialize};

use crate::log;

/// The key file's tag for Enclave keys.
const KIND: &str = "secure-enclave";

/// The key file for an Enclave key.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EnclaveFile {
    v: u32,
    kind: String,
    /// `p384` or `p256`.
    classical: String,
    classical_blob: String,
    mldsa87_blob: String,
    /// The dual key (wire-format §2), for checking that the blobs still give the same key.
    public_key: String,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// An Enclave key file whose checks that need no Enclave have passed: the blobs decode, and
/// the key is dual with the classical half the file names.
struct Checked {
    classical: Classical,
    classical_blob: Vec<u8>,
    mldsa87_blob: Vec<u8>,
    public_key: PublicKey,
}

impl EnclaveFile {
    /// Parse and check the fields that need no Enclave.
    fn parse(bytes: &[u8]) -> Result<Checked, String> {
        let f: EnclaveFile =
            serde_json::from_slice(bytes).map_err(|e| format!("not a valid key file: {e}"))?;
        if f.v != 1 || f.kind != KIND {
            return Err(format!(
                "unsupported key file (v {}, kind `{}`)",
                f.v, f.kind
            ));
        }
        let classical = match f.classical.as_str() {
            "p384" => Classical::P384,
            "p256" => Classical::P256,
            other => return Err(format!("unknown classical half `{other}`")),
        };
        let dec = |s: &str, what: &str| {
            b64()
                .decode(s)
                .map_err(|e| format!("{what} is not base64: {e}"))
        };
        let cb = dec(&f.classical_blob, "classical_blob")?;
        let mb = dec(&f.mldsa87_blob, "mldsa87_blob")?;
        let pk = PublicKey::from_spki(&dec(&f.public_key, "public_key")?)
            .map_err(|e| format!("public_key: {e}"))?;
        require_dual(&pk, "client").map_err(|e| e.to_string())?;
        if pk.algorithm() != classical.algorithm() {
            return Err(format!(
                "public_key is {} but classical is `{}`",
                pk.algorithm().as_str(),
                f.classical
            ));
        }
        Ok(Checked {
            classical,
            classical_blob: cb,
            mldsa87_blob: mb,
            public_key: pk,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classical {
    P256,
    P384,
}

impl Classical {
    fn algorithm(self) -> relay_core::keys::Algorithm {
        match self {
            Classical::P256 => relay_core::keys::Algorithm::P256MlDsa87,
            Classical::P384 => relay_core::keys::Algorithm::P384MlDsa87,
        }
    }
}

/// Load the client key at `path`, or make one if there is none.
pub fn load_or_create(path: &Path) -> Result<Arc<dyn DeviceSigner>, String> {
    match read_key_file(path) {
        Ok((bytes, meta)) => {
            // Before the contents go anywhere, and above all before the Enclave.
            strict_modes(path, &meta).map_err(|e| {
                format!(
                    "client key {}: {e}; it must be yours, mode 0600, in a directory only you can write",
                    path.display()
                )
            })?;
            let key = if bytes.trim_ascii_start().starts_with(b"{") {
                load_enclave(&bytes).map_err(|e| {
                    format!(
                        "client key {}: {e}; delete it and pair again",
                        path.display()
                    )
                })?
            } else {
                load_pem(&bytes).map_err(|e| {
                    format!(
                        "client key {}: {e}; move it aside and pair again",
                        path.display()
                    )
                })?
            };
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create(path),
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

/// The file's contents and the metadata of the same open file (no race between them).
fn read_key_file(path: &Path) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, std::fs::Metadata)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    f.read_to_end(&mut bytes)?;
    Ok((bytes, meta))
}

/// The key file's modes (see the module comment): `file` is the open file's metadata.
#[cfg(unix)]
fn strict_modes(path: &Path, file: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let dir = std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .ok_or("its directory can't be resolved")?;
    let d = std::fs::metadata(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    check_modes(
        crate::ffi::unix::effective_uid(),
        (file.is_file(), file.uid(), file.mode()),
        (d.uid(), d.mode()),
    )
    .map_err(|e| e.replace("the directory", &format!("its directory {}", dir.display())))
}

#[cfg(not(unix))]
fn strict_modes(_: &Path, _: &std::fs::Metadata) -> Result<(), String> {
    Ok(())
}

/// The rule itself, apart from the file system: `file` is (regular file, owner, mode) and `dir`
/// is (owner, mode).
#[cfg(unix)]
fn check_modes(euid: u32, file: (bool, u32, u32), dir: (u32, u32)) -> Result<(), String> {
    let (regular, file_uid, file_mode) = file;
    let (dir_uid, dir_mode) = dir;
    if !regular {
        return Err("it is not a regular file".into());
    }
    if file_uid != euid {
        return Err(format!("it is owned by uid {file_uid}, not {euid}"));
    }
    if file_mode & 0o077 != 0 {
        return Err(format!(
            "its mode is {:04o}; group and others must have no access",
            file_mode & 0o7777
        ));
    }
    if dir_uid != euid && dir_uid != 0 {
        return Err(format!("the directory is owned by uid {dir_uid}"));
    }
    if dir_mode & 0o022 != 0 {
        return Err(format!(
            "the directory's mode is {:04o}; group and others must not write to it",
            dir_mode & 0o7777
        ));
    }
    Ok(())
}

fn load_pem(bytes: &[u8]) -> Result<Arc<dyn DeviceSigner>, String> {
    let pem = std::str::from_utf8(bytes).map_err(|_| "not a PEM file".to_string())?;
    let key = SoftwareKey::from_pkcs8_pem(pem).map_err(|e| e.to_string())?;
    // Clients from before dual keys re-pair (docs/pqc-plan.md, cutover).
    require_dual(&key.public_key(), "client").map_err(|e| e.to_string())?;
    Ok(Arc::new(key))
}

/// First run: an Enclave key where there is one, else a software key; written with mode 0600,
/// never over an existing file.
fn create(path: &Path) -> Result<Arc<dyn DeviceSigner>, String> {
    let (key, contents, what): (Arc<dyn DeviceSigner>, zeroize::Zeroizing<Vec<u8>>, String) =
        match enclave::create()? {
            Some((key, file)) => {
                let what = format!(
                    "a Secure Enclave {} client key",
                    key.public_key().algorithm().as_str()
                );
                (Arc::new(key), zeroize::Zeroizing::new(file), what)
            }
            None => {
                let key = SoftwareKey::generate_dual();
                let pem = key.to_pkcs8_pem().map_err(|e| e.to_string())?;
                let what = format!(
                    "a {} client key file",
                    key.public_key().algorithm().as_str()
                );
                (
                    Arc::new(key),
                    zeroize::Zeroizing::new(pem.as_bytes().to_vec()),
                    what,
                )
            }
        };
    make_parent_dirs(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(path)
        .and_then(|mut f| f.write_all(&contents))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    log::warn(&format!("generated {what} at {}", path.display()));
    Ok(key)
}

/// Make the key file's missing directories, the user's alone (0700), so the file passes the
/// strict modes. Existing directories are left as they are.
fn make_parent_dirs(path: &Path) -> Result<(), String> {
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))
}

fn load_enclave(bytes: &[u8]) -> Result<Arc<dyn DeviceSigner>, String> {
    let c = EnclaveFile::parse(bytes)?;
    Ok(Arc::new(enclave::EnclaveKey::load(
        c.classical,
        c.classical_blob,
        c.mldsa87_blob,
        c.public_key,
    )?))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod enclave {
    use super::*;
    use crate::ffi::enclave::{self as se, Kind};

    impl Classical {
        fn kind(self) -> Kind {
            match self {
                Classical::P256 => Kind::P256,
                Classical::P384 => Kind::P384,
            }
        }
        /// The key file's `classical` tag (only Enclave keys are written).
        fn name(self) -> &'static str {
            match self {
                Classical::P256 => "p256",
                Classical::P384 => "p384",
            }
        }
    }

    /// A dual client key held by the Secure Enclave as two wrapped blobs.
    pub struct EnclaveKey {
        classical: Classical,
        classical_blob: Vec<u8>,
        mldsa87_blob: Vec<u8>,
        public_key: PublicKey,
    }

    impl EnclaveKey {
        /// Load the blobs and check that they still give `expected`.
        pub fn load(
            classical: Classical,
            classical_blob: Vec<u8>,
            mldsa87_blob: Vec<u8>,
            expected: PublicKey,
        ) -> Result<Self, String> {
            if !se::available() {
                return Err(
                    "it holds a Secure Enclave key, and this device has no Secure Enclave".into(),
                );
            }
            let refused = |e: String| format!("the Secure Enclave refused it ({e})");
            let point = se::public_key(classical.kind(), &classical_blob).map_err(refused)?;
            let raw = se::public_key(Kind::MlDsa87, &mldsa87_blob).map_err(refused)?;
            let pk = PublicKey::dual_from_parts(&point, &raw).map_err(|e| e.to_string())?;
            if pk != expected {
                return Err("its blobs no longer give the key it was paired with".into());
            }
            Ok(EnclaveKey {
                classical,
                classical_blob,
                mldsa87_blob,
                public_key: pk,
            })
        }
    }

    impl DeviceSigner for EnclaveKey {
        fn public_key(&self) -> PublicKey {
            self.public_key.clone()
        }

        /// Both halves over the same bytes: the classical `r || s`, then ML-DSA-87.
        fn sign_message(&self, msg: &[u8]) -> Result<Signature, String> {
            let mut sig = se::sign(self.classical.kind(), &self.classical_blob, msg)
                .map_err(|e| format!("Secure Enclave: {e}"))?;
            sig.extend(
                se::sign(Kind::MlDsa87, &self.mldsa87_blob, msg)
                    .map_err(|e| format!("Secure Enclave: {e}"))?,
            );
            Signature::from_bytes(sig).map_err(|e| e.to_string())
        }
    }

    /// Make an Enclave key and its file contents, or `None` if this device has no Enclave or it
    /// can't make ML-DSA-87 keys. P-384 is preferred; P-256 if the Enclave refuses P-384.
    pub fn create() -> Result<Option<(EnclaveKey, Vec<u8>)>, String> {
        if !se::available() {
            return Ok(None);
        }
        let mldsa87_blob = match se::create(Kind::MlDsa87) {
            Ok(b) => b,
            Err(e) => {
                log::warn(&format!(
                    "the Secure Enclave can't make an ML-DSA-87 key ({e}); using a key file"
                ));
                return Ok(None);
            }
        };
        let p384 = se::create(Kind::P384).and_then(|b| se::public_key(Kind::P384, &b).map(|_| b));
        let (classical, classical_blob) = match p384 {
            Ok(b) => (Classical::P384, b),
            Err(e) => {
                log::warn(&format!(
                    "the Secure Enclave refused a P-384 key ({e}); using P-256"
                ));
                (
                    Classical::P256,
                    se::create(Kind::P256).map_err(|e| format!("Secure Enclave P-256: {e}"))?,
                )
            }
        };
        let point = se::public_key(classical.kind(), &classical_blob)?;
        let raw = se::public_key(Kind::MlDsa87, &mldsa87_blob)?;
        let pk = PublicKey::dual_from_parts(&point, &raw).map_err(|e| e.to_string())?;
        let key = EnclaveKey::load(classical, classical_blob, mldsa87_blob, pk)?;
        // One signature through the core's check before the key is kept.
        relay_core::signing::sign_checked(&key, b"relay-pkcs11 client key check")
            .map_err(|e| format!("the new Secure Enclave key does not sign: {e}"))?;
        let file = EnclaveFile {
            v: 1,
            kind: KIND.into(),
            classical: classical.name().into(),
            classical_blob: b64().encode(&key.classical_blob),
            mldsa87_blob: b64().encode(&key.mldsa87_blob),
            public_key: b64().encode(key.public_key.spki()),
        };
        let json = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
        Ok(Some((key, json)))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
mod enclave {
    use super::*;

    /// No Secure Enclave on this platform.
    pub enum EnclaveKey {}

    impl EnclaveKey {
        pub fn load(_: Classical, _: Vec<u8>, _: Vec<u8>, _: PublicKey) -> Result<Self, String> {
            Err("it holds a Secure Enclave key, and this platform has no Secure Enclave".into())
        }
    }

    impl DeviceSigner for EnclaveKey {
        fn public_key(&self) -> PublicKey {
            match *self {}
        }
        fn sign_message(&self, _: &[u8]) -> Result<Signature, String> {
            match *self {}
        }
    }

    pub fn create() -> Result<Option<(EnclaveKey, Vec<u8>)>, String> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> std::path::PathBuf {
        let mut b = [0u8; 8];
        relay_core::signing::random_bytes(&mut b);
        let d = std::env::temp_dir().join(format!("relay-client-key-{}", hex::encode(b)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample(classical: &str, pk: &PublicKey) -> serde_json::Value {
        serde_json::json!({
            "v": 1, "kind": KIND, "classical": classical,
            "classical_blob": "AAAA", "mldsa87_blob": "AAAA",
            "public_key": b64().encode(pk.spki()),
        })
    }

    #[test]
    fn enclave_file_parsing() {
        let p384 = SoftwareKey::generate_dual().public_key();
        let p256 = SoftwareKey::generate_dual_p256().public_key();
        let ok = |v: serde_json::Value| EnclaveFile::parse(&serde_json::to_vec(&v).unwrap());
        assert_eq!(
            ok(sample("p384", &p384)).unwrap().classical,
            Classical::P384
        );
        assert_eq!(
            ok(sample("p256", &p256)).unwrap().classical,
            Classical::P256
        );
        // The classical tag must match the key.
        assert!(ok(sample("p256", &p384)).is_err());
        assert!(ok(sample("p521", &p384)).is_err());
        // A single key is not a client key.
        let single = SoftwareKey::generate_p256().public_key();
        assert!(ok(sample("p256", &single)).is_err());
        for (field, value) in [
            ("v", serde_json::json!(2)),
            ("kind", serde_json::json!("file")),
            ("classical_blob", serde_json::json!("not base64!")),
            ("extra", serde_json::json!(1)),
        ] {
            let mut v = sample("p384", &p384);
            v[field] = value;
            assert!(ok(v).is_err(), "{field}");
        }
    }

    /// The rule: owner, regular file, no group or other access; the directory the user's or
    /// root's, writable by no one else.
    #[cfg(unix)]
    #[test]
    fn strict_mode_rule() {
        let me = 501;
        let ok = (true, me, 0o100600);
        let dir = (me, 0o40700);
        check_modes(me, ok, dir).unwrap();
        check_modes(me, (true, me, 0o100400), (0, 0o41755)).unwrap();
        check_modes(me, ok, (me, 0o40755)).unwrap();
        for (file, dir, want) in [
            ((false, me, 0o600), dir, "regular file"),
            ((true, 0, 0o600), dir, "owned by uid 0"),
            ((true, 502, 0o600), dir, "owned by uid 502"),
            ((true, me, 0o640), dir, "0640"),
            ((true, me, 0o604), dir, "0604"),
            ((true, me, 0o610), dir, "0610"),
            (ok, (502, 0o700), "directory is owned by uid 502"),
            (ok, (me, 0o770), "0770"),
            (ok, (me, 0o1777), "1777"),
            (ok, (0, 0o757), "0757"),
        ] {
            let e = check_modes(me, file, dir).unwrap_err();
            assert!(e.contains(want), "{file:?} {dir:?}: {e}");
        }
    }

    /// On disk: a loose file or directory stops the load before the contents are parsed, let
    /// alone handed to the Enclave, for Enclave and PEM files alike.
    #[cfg(unix)]
    #[test]
    fn strict_modes_on_disk() {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        let d = temp_dir();
        set(&d, 0o700);
        let path = d.join("client.key");
        // Not even JSON past the first byte: if the modes pass, parsing fails instead.
        std::fs::write(&path, b"{ not json").unwrap();
        set(&path, 0o600);
        let e = load_or_create(&path).err().unwrap();
        assert!(e.contains("not a valid key file"), "{e}");
        set(&path, 0o644);
        let e = load_or_create(&path).err().unwrap();
        assert!(
            e.contains("0644") && e.contains("must be yours, mode 0600"),
            "{e}"
        );
        set(&path, 0o600);
        set(&d, 0o770);
        let e = load_or_create(&path).err().unwrap();
        assert!(e.contains("its directory") && e.contains("0770"), "{e}");
        set(&d, 0o700);
        // A symlink to a good file is judged by the file and the file's directory.
        let link = d.join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let e = load_or_create(&link).err().unwrap();
        assert!(e.contains("not a valid key file"), "{e}");
        // PEM: the same rule.
        let pem = d.join("client.pem");
        let pem_text = SoftwareKey::generate_dual().to_pkcs8_pem().unwrap();
        std::fs::write(&pem, pem_text.as_bytes()).unwrap();
        set(&pem, 0o644);
        let e = load_or_create(&pem).err().unwrap();
        assert!(
            e.contains("0644") && e.contains("must be yours, mode 0600"),
            "{e}"
        );
        set(&pem, 0o600);
        load_or_create(&pem).unwrap();
        set(&d, 0o777);
        let e = load_or_create(&pem).err().unwrap();
        assert!(e.contains("its directory") && e.contains("0777"), "{e}");
        set(&d, 0o700);
        std::fs::remove_dir_all(d).unwrap();
    }

    /// New key files land in directories only the user can write.
    #[cfg(unix)]
    #[test]
    fn new_directories_are_0700() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp_dir();
        make_parent_dirs(&d.join("a/b/client.key")).unwrap();
        for p in [d.join("a"), d.join("a/b")] {
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn pem_keys_still_load_and_new_files_are_0600() {
        let d = temp_dir();
        let path = d.join("client.pem");
        let key = SoftwareKey::generate_dual_p256();
        std::fs::write(&path, key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            load_or_create(&path).unwrap().public_key(),
            key.public_key()
        );
        // A single P-256 key from before dual keys is refused.
        std::fs::write(
            &path,
            SoftwareKey::generate_p256()
                .to_pkcs8_pem()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        assert!(load_or_create(&path).err().unwrap().contains("pair again"));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Only with an Enclave and RELAY_TEST_ENCLAVE=1 (Brian's Mac): CI and Linux use the file.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn enclave_key_first_run_reload_and_refusal() {
        if std::env::var("RELAY_TEST_ENCLAVE").as_deref() != Ok("1") {
            eprintln!("skipped: set RELAY_TEST_ENCLAVE=1 on a Mac with a Secure Enclave");
            return;
        }
        let d = temp_dir();
        let path = d.join("client.key");
        let key = load_or_create(&path).unwrap();
        // The file holds blobs, not a PEM, and the key is the preferred P-384 shape.
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes.starts_with(b"{"),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(
            EnclaveFile::parse(&bytes).unwrap().classical,
            Classical::P384
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // CryptoKit and SecKey sign; relay-core verifies both halves.
        let sig = relay_core::signing::sign_checked(&*key, b"hello").unwrap();
        assert_eq!(sig.as_bytes().len(), relay_core::keys::DUAL_P384_SIG_LEN);
        // Reloading gives the same key.
        assert_eq!(
            load_or_create(&path).unwrap().public_key(),
            key.public_key()
        );

        // NEVER hand the Enclave an altered blob. A P-384 `toid` blob with one byte flipped
        // panicked the Secure Enclave Processor and with it the whole Mac (2026-12-07). Only
        // genuine blobs this Enclave made may reach it, in tests as in code.

        // Genuine blobs that give another key than the one paired: refused.
        let other = d.join("other.key");
        load_or_create(&other).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let w: serde_json::Value = serde_json::from_slice(&std::fs::read(&other).unwrap()).unwrap();
        v["mldsa87_blob"] = w["mldsa87_blob"].clone();
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        let e = load_or_create(&path).err().unwrap();
        assert!(e.contains("no longer give the key"), "{e}");
        std::fs::remove_dir_all(d).unwrap();
    }
}
